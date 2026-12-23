from http.client import HTTPConnection
from http.server import ThreadingHTTPServer
import json
from threading import Lock,Thread
from types import SimpleNamespace
import pytest
from megalodon.dashboard import DashboardHandler


@pytest.fixture
def local_api(monkeypatch):
    calls=[]
    provider=SimpleNamespace(token='a'*32,snapshot=lambda **kwargs:{'state':'ready'},
                             search=lambda query:calls.append(query) or [],action=lambda body:calls.append(body) or {'state':'ready'})
    handler=type('IntelligenceHandler',(DashboardHandler,),dict(knowledge=provider,intelligence=provider,
        maintenance_lock=Lock(),http_read_password=None,http_password_verifier=None))
    monkeypatch.setattr('megalodon.dashboard._tool_management_user',lambda:True)
    server=ThreadingHTTPServer(('127.0.0.1',0),handler);worker=Thread(target=server.serve_forever,daemon=True);worker.start()
    def request(method,path,body=None,omit=(),extra=()):
        raw=body if isinstance(body,bytes) else json.dumps(body).encode() if body is not None else None
        host=f'127.0.0.1:{server.server_port}'
        headers=[('Host',host),('X-Megalodon-Check','1')] if method=='GET' else [('Host',host),('Origin','http://'+host),('Content-Type','application/json'),('X-Megalodon-Intelligence-Token',provider.token),('Content-Length',str(len(raw or b'')))]
        conn=HTTPConnection('127.0.0.1',server.server_port,timeout=2);conn.putrequest(method,path,skip_host=True)
        for k,v in headers:
            if k not in omit:conn.putheader(k,v)
        for k,v in extra:conn.putheader(k,v)
        conn.endheaders(raw);r=conn.getresponse();result=(r.status,r.read());conn.close();return result
    yield SimpleNamespace(request=request,calls=calls,handler=handler,provider=provider)
    server.shutdown();server.server_close();worker.join(2)


def test_protected_status_search_and_action(local_api):
    assert local_api.request('GET','/api/knowledge')[0]==200
    assert local_api.request('GET','/api/intelligence')[0]==200
    assert local_api.request('GET','/api/knowledge/search?q=network')[0]==200
    assert local_api.request('POST','/api/knowledge',{'action':'update'})[0]==200
    assert local_api.calls==['network',{'action':'update'}]


@pytest.mark.parametrize('target', ['knowledge', 'intelligence', 'defense'])
def test_action_tokens_are_service_bound_and_replaced_tokens_are_rejected(local_api, target):
    # The ordinary fixture shares one provider. Use distinct services here so
    # accidentally checking a different service's token cannot pass unnoticed.
    calls=[]
    providers={}
    for name, character in [('knowledge','a'), ('intelligence','b'), ('defense','c')]:
        def record(body, service=name):
            calls.append((service, body))
            return {'state':'ready'}
        providers[name]=SimpleNamespace(token=character*32, action=record, start=record)
        setattr(local_api.handler, name, providers[name])
    body={'action': {'knowledge':'update', 'intelligence':'cancel', 'defense':'scan_files'}[target]}
    header='X-Megalodon-Defense-Token' if target=='defense' else 'X-Megalodon-Intelligence-Token'

    def send(token, token_header=header):
        return local_api.request('POST', '/api/'+target, body,
            omit=['X-Megalodon-Intelligence-Token'], extra=[(token_header, token)])[0]

    # Every request uses the actual loopback HTTP router and otherwise-valid
    # origin, host, content type and length. Providers only record calls.
    for name, provider in providers.items():
        if name != target:
            assert send(provider.token)==403
            assert calls==[]
    other_header='X-Megalodon-Intelligence-Token' if target=='defense' else 'X-Megalodon-Defense-Token'
    assert send(providers[target].token, other_header)==403
    assert calls==[]
    expected=202 if target=='defense' else 200
    assert send(providers[target].token)==expected
    assert calls==[(target, body)]

    previous=providers[target].token
    providers[target].token='d'*32
    calls.clear()
    assert send(previous)==403
    assert calls==[]
    assert send(providers[target].token)==expected
    assert calls==[(target, body)]


@pytest.mark.parametrize('header',['Host','Origin','Content-Type','X-Megalodon-Intelligence-Token'])
def test_missing_authorization(local_api,header):
    assert local_api.request('POST','/api/intelligence',{'action':'cancel'},omit=[header])[0] in {400,403}
    assert not local_api.calls


@pytest.mark.parametrize('extra',[[('Origin','http://evil.test')],[('X-Megalodon-Intelligence-Token','a'*32)],[('Content-Encoding','gzip')],[('Transfer-Encoding','chunked')]])
def test_ambiguous_headers(local_api,extra):
    assert local_api.request('POST','/api/knowledge',{'action':'update'},extra=extra)[0]==403
    assert not local_api.calls


@pytest.mark.parametrize('body',[b'{"action":"update","action":"rollback"}',b'{"x":NaN}',b'[]',b'null',b'['*2000])
def test_invalid_requests(local_api,body):
    assert local_api.request('POST','/api/knowledge',body)[0]==422
    assert not local_api.calls


def test_reads_require_explicit_local_header(local_api):
    assert local_api.request('GET','/api/knowledge',omit=['X-Megalodon-Check'])[0]==403
    assert local_api.request('GET','/api/knowledge/search?q=a&q=b')[0]==422


def test_stories_read_has_no_caller_parameters(local_api, monkeypatch):
    path = '/api/intelligence?view=stories'
    monkeypatch.setattr('megalodon.intel_stories.snapshot', lambda p: local_api.calls.append(p) or {'gaps': []})
    assert local_api.request('GET', path, omit=['X-Megalodon-Check'])[0] == 403
    for query in ('view=stories&q=1', 'view=stories&view=stories', 'view=%73tories'):
        assert local_api.request('GET', '/api/intelligence?'+query)[0] == 422
    assert local_api.request('POST', path, {})[0] == 405
    with local_api.handler.context_read_lock:
        assert local_api.request('GET', path)[0] == 409
    assert local_api.calls == []
    code, raw = local_api.request('GET', path)
    assert code == 200 and json.loads(raw) == {'gaps': []}
    assert local_api.calls == [local_api.provider]


def test_kev_view_is_an_explicit_fixed_local_read(local_api):
    path = '/api/knowledge?view=kev'
    index = dict(generation='sample', edition='2026.12.15', coverage='Supported published records',
                 retrieved_at='2026-12-15T00:00:00Z', identifiers=['CVE-2026-0001'])
    local_api.provider.kev_index = lambda: local_api.calls.append('index') or index
    assert local_api.request('GET', path, omit=['X-Megalodon-Check'])[0] == 403
    assert local_api.request('GET', path, extra=[('X-Megalodon-Check', '1')])[0] == 403
    local_api.handler.http_read_password = 'test-only'
    assert local_api.request('GET', path)[0] == 401
    local_api.handler.http_read_password = None
    for query in ('view=', 'view=other', 'view=%6bev', 'view=kev&view=kev',
                  'view=kev&q=CVE-2026-0001', 'view=kev&notice=USN-1234-1'):
        assert local_api.request('GET', '/api/knowledge?' + query)[0] == 422
    assert local_api.request('GET', '/api/knowledge')[0] == 200
    assert local_api.request('POST', path, {'action': 'update'})[0] == 405
    assert not local_api.calls
    status, raw = local_api.request('GET', path)
    assert status == 200 and json.loads(raw) == index
    assert local_api.calls == ['index']

    def invalid_index():
        raise ValueError('private diagnostic')

    local_api.provider.kev_index = invalid_index
    status, raw = local_api.request('GET', path)
    assert status == 422 and b'KEV' in raw and b'private diagnostic' not in raw


def test_epss_view_reads_only_a_closed_list_of_cve_ids(local_api):
    asked = []
    answer = dict(edition=dict(model_version='v1', score_date='2026-12-16', rows=2, attribution='FIRST'),
                  scores=[dict(cve='CVE-2026-0001', epss=0.5, percentile=0.9)], gaps=[], note='n')
    local_api.provider.epss_scores = lambda ids: asked.append(ids) or answer
    good = '/api/knowledge?view=epss&ids=CVE-2026-0001,CVE-2026-12345678'
    assert local_api.request('GET', good, omit=['X-Megalodon-Check'])[0] == 403
    for query in ('view=epss', 'view=epss&ids=', 'view=epss&ids=cve-2026-0001', 'view=epss&ids=CVE-2026-0001,CVE-2026-0001',
                  'view=epss&ids=CVE-2026-0001&ids=CVE-2026-0002', 'view=epss&ids=CVE-2026-0001&q=x',
                  'view=kev&ids=CVE-2026-0001', 'view=epss&ids=CVE-2026-0001%2C..%2Fx',
                  'view=epss&ids=' + ','.join(f'CVE-2026-{1000 + i}' for i in range(51))):
        assert local_api.request('GET', '/api/knowledge?' + query)[0] == 422, query
    assert asked == []
    status, raw = local_api.request('GET', good)
    assert status == 200 and json.loads(raw) == answer
    assert asked == [['CVE-2026-0001', 'CVE-2026-12345678']]

    def missing(ids):
        raise ValueError('/home/someone/.local/share/megalodon/epss is private')
    local_api.provider.epss_scores = missing
    status, raw = local_api.request('GET', good)
    assert status == 422 and b'No verified local EPSS edition' in raw and b'/home/' not in raw


@pytest.mark.parametrize('query',['','?device=','?device=not-an-ip','?device=192.0.2.1&device=192.0.2.2',
    '?device=192.0.2.1&action=analyze','?device=fe80::1%25eth0','?device='+('a'*65)])
def test_context_query_is_closed_before_projection(local_api,query):
    local_api.provider.context_for_device=lambda address:pytest.fail('Invalid query reached evidence projection')
    assert local_api.request('GET','/api/intelligence/context'+query)[0]==422
    assert not local_api.calls


def test_context_read_authorization_and_concurrency(local_api):
    local_api.provider.context_for_device=lambda address:local_api.calls.append(address) or {'subject':address}
    path='/api/intelligence/context?device=192.0.2.1'
    assert local_api.request('GET',path,omit=['X-Megalodon-Check'])[0]==403
    assert local_api.request('GET',path,extra=[('X-Megalodon-Check','1')])[0]==403
    local_api.handler.http_read_password='test-only'
    assert local_api.request('GET',path)[0]==401
    local_api.handler.http_read_password=None
    with local_api.handler.context_read_lock:
        assert local_api.request('GET',path)[0]==409
    assert not local_api.calls
    with local_api.handler.maintenance_lock:
        assert local_api.request('GET',path)[0]==200
    assert local_api.calls==['192.0.2.1']
    assert local_api.request('POST',path,{'action':'analyze'})[0]==405


def test_context_failure_releases_lock_and_keeps_error_finite(local_api):
    def unavailable(address):raise ValueError('PRIVATE_SOURCE_PATH')
    local_api.provider.context_for_device=unavailable
    path='/api/intelligence/context?device=192.0.2.1'
    status,raw=local_api.request('GET',path)
    assert status==422 and b'PRIVATE_SOURCE_PATH' not in raw
    local_api.provider.context_for_device=lambda address:{'subject':address}
    assert local_api.request('GET',path)[0]==200


@pytest.mark.parametrize('address',['192.0.2.8','2001:db8::8'])
def test_context_http_reads_real_evidence_without_inference_or_review(local_api,private_tmp_path,address):
    from megalodon.config import Settings
    from megalodon.evidence_storage import EvidenceStorage,utc,GIB
    from megalodon.intelligence import IntelligenceService

    clock=[1790816400]
    evidence=EvidenceStorage(Settings(db_path=private_tmp_path/'old.db'),home=private_tmp_path,
        clock=lambda:clock[0],monotonic=lambda:clock[0])
    evidence.apply(evidence.preview(dict(profile='home',retention_days=14,cap_bytes=20*GIB))['preview_id'])
    evidence.append_records('flows',[dict(observed_at=utc(clock[0]-10),source='zeek-conn',
        data=dict(src_ip=address,dst_ip='198.51.100.1',protocol='TCP',src_port=55000,dst_port=443,interface='eth0'))])
    service=IntelligenceService(evidence,SimpleNamespace(for_pattern=lambda rule:[]),
        SimpleNamespace(settings=Settings()),model=lambda *a,**kw:pytest.fail('Read-only route invoked AI'))
    local_api.handler.intelligence=service
    before=evidence.history(category='intelligence')['total']
    try:
        status,raw=local_api.request('GET','/api/intelligence/context?device='+address)
        context=json.loads(raw)
        assert status==200 and len(raw)<=3072
        assert context['subject']==address and context['groups'][0]['record_count']==1
        assert context['comparison']==dict(state='unavailable',reason='no_baseline')
        assert 'incomplete_window' in context['coverage']['missing']
        assert service.reviews=={} and evidence.history(category='intelligence')['total']==before
        entry=next(e for e in evidence._catalog['entries'] if e['category']=='flows')
        entry['state']='retired'
        status,raw=local_api.request('GET','/api/intelligence/context?device='+address)
        assert status==200 and json.loads(raw)['groups']==[]
        assert 'no_qualified_records' in json.loads(raw)['coverage']['missing']
    finally:
        service.close();evidence.close()


def test_news_read_and_action_stay_inside_existing_authorization(local_api):
    provider = local_api.provider
    provider.news = SimpleNamespace(snapshot=lambda: local_api.calls.append('news') or {'rows': []})
    path = '/api/knowledge?view=news'
    assert local_api.request('GET', path, omit=['X-Megalodon-Check'])[0] == 403
    assert local_api.request('GET', path+'&url=untrusted')[0] == 422
    assert local_api.request('GET', path+'&view=news')[0] == 422
    assert local_api.request('GET', '/api/knowledge?view=%6eews')[0] == 422
    assert local_api.request('POST', '/api/knowledge', {'action':'news-check'}, omit=['Origin'])[0] == 403
    assert local_api.request('POST', '/api/knowledge', {'action':'news-check'},
                             omit=['X-Megalodon-Intelligence-Token'])[0] == 403
    assert local_api.calls == []
    status, raw = local_api.request('GET', path)
    assert status == 200 and json.loads(raw) == {'rows': [], 'token': provider.token}
    assert local_api.request('POST', '/api/knowledge', {'action':'news-check'})[0] == 200
    assert local_api.calls == ['news', {'action':'news-check'}]


def test_cve_view_reads_only_a_closed_list_of_cve_ids(local_api):
    asked = []
    answer = dict(records=[dict(cve='CVE-2026-0001', state='PUBLISHED')], missing=['CVE-2026-12345678'], busy=False)
    local_api.provider.cve_records = lambda ids: asked.append(ids) or answer
    good = '/api/knowledge?view=cve&ids=CVE-2026-0001,CVE-2026-12345678'
    assert local_api.request('GET', good, omit=['X-Megalodon-Check'])[0] == 403
    for query in ('view=cve', 'view=cve&ids=', 'view=cve&ids=cve-2026-0001', 'view=cve&ids=CVE-2026-0001,CVE-2026-0001',
                  'view=cve&ids=CVE-2026-0001&q=x', 'view=cve&ids=CVE-2026-0001%2C..%2Fx',
                  'view=cve&ids=' + ','.join(f'CVE-2026-{1000 + i}' for i in range(51))):
        assert local_api.request('GET', '/api/knowledge?' + query)[0] == 422, query
    assert asked == []
    status, raw = local_api.request('GET', good)
    assert status == 200 and json.loads(raw) == answer
    assert asked == [['CVE-2026-0001', 'CVE-2026-12345678']]


def test_relations_view_passes_one_key_to_the_library(local_api):
    asked = []
    answer = dict(center='PORT_SCAN', nodes=[], edges=[], more=0, note='n', context_only=True, generation='g')
    local_api.provider.relations = lambda key: asked.append(key) or answer
    good = '/api/knowledge?view=relations&key=PORT_SCAN'
    assert local_api.request('GET', good, omit=['X-Megalodon-Check'])[0] == 403
    for query in ('view=relations', 'view=relations&key=PORT_SCAN&key=SYN_FLOOD', 'view=relations&key=PORT_SCAN&q=x'):
        assert local_api.request('GET', '/api/knowledge?' + query)[0] == 422, query
    assert asked == []
    status, raw = local_api.request('GET', good)
    assert status == 200 and json.loads(raw) == answer and asked == ['PORT_SCAN']

    def refuse(key):
        raise ValueError('Unknown MEGALODON rule')
    local_api.provider.relations = refuse
    assert local_api.request('GET', '/api/knowledge?view=relations&key=NOPE')[0] == 422
