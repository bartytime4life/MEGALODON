"""Only synthetic local rows exercise the story projection and replay."""
import json
from shutil import which
import sqlite3
import subprocess
from threading import RLock
from types import SimpleNamespace

import pytest

from megalodon.dashboard_stories import STORIES_JS
from megalodon.evidence_storage import utc
from megalodon.intel_stories import HOUR, _project, snapshot
from megalodon.intelligence import IntelligenceService
from megalodon.security_patterns import analyze_hour

START = 1790812800
SEGMENT = 'a'*32


def event(n, start=START, port=443):
    return dict(source='zeek-conn', observed_at=utc(start + 60*n + 1),
                data=dict(src_ip='192.0.2.1', dst_ip='198.51.100.2', protocol='TCP',
                          src_port=32100, dst_port=port, interface='eth0',
                          source_id=str(n), first_seen=utc(start + 60*n),
                          app_proto='tls', untrusted='secret'))


def retained(n, **kwargs):
    row = event(n, **kwargs)
    return 'flows', SEGMENT, dict(row, id=n+1, data=json.dumps(row['data']))


def test_projection_rejects_conflicts_and_private_fields():
    _, _, update = retained(1)
    update.update(observed_at=utc(START+99), id=200)
    records = [retained(0), retained(0, port=22), retained(1), ('flows', SEGMENT, update),
               retained(2, start=START-HOUR), retained(3, start=START+HOUR)]
    gaps = set()
    geo = SimpleNamespace(lookup=lambda ip: dict(country='FR'))
    flows, names = _project(records, START, START+HOUR, geo, gaps)
    assert not names and len(flows) == 1
    assert flows[0]['ref'] == SEGMENT+':200' and flows[0]['country'] == 'FR'
    assert 'secret' not in json.dumps(flows)
    assert any('Conflicting' in warning for warning in gaps)


def test_dns_grouping_uses_only_flagged_dns_queries():
    def detected(rule, **facts):
        return ('packets', SEGMENT, dict(id=1, rule_id=rule, observed_at=utc(START),
                                          src_ip='192.0.2.1', evidence_json=json.dumps(facts)))
    records = [detected('IOC_MATCH', matched_direction='dns_query', matched_domain='a.example.co.uk'),
               detected('DGA_DOMAIN', name_source='dns_query', domain='b.example.co.uk'),
               detected('DGA_DOMAIN', name_source='tls', domain='skip.example.org'),
               detected('IOC_MATCH', matched_direction='dns_query', matched_domain='/invalid')]
    gaps = set()
    flows, names = _project(records, START, START+HOUR, None, gaps)
    assert not flows and gaps
    assert [r['name'] for r in names] == ['a.example.co.uk', 'b.example.co.uk']
    assert {r['domain'] for r in names} == {'example.co.uk'}


def test_readonly_page_and_compatible_groups(tmp_path):
    end = START + 25 * HOUR
    db = sqlite3.connect(':memory:')
    db.row_factory = sqlite3.Row
    db.execute('CREATE TABLE records(id INTEGER PRIMARY KEY, observed_at TEXT, source TEXT, data TEXT)')
    db.executemany('INSERT INTO records VALUES (NULL,?,?,?)',
                   [(r['observed_at'], r['source'], json.dumps(r['data'])) for r in map(event, range(60))])
    db.execute('PRAGMA query_only=ON')
    entry = dict(id=SEGMENT, category='flows', state='open', created_at=utc(START))
    e = SimpleNamespace(root=tmp_path, clock=lambda: end, lock=RLock(), enabled=False,
                        retention_days=14, _catalog={'entries':[entry]},
                        _db=lambda entry: db, derived_available=lambda entry: True)
    p = IntelligenceService(e, None, SimpleNamespace())
    try:
        view = snapshot(p)
        assert len(view['flows']) == 60 and not view['gaps']
        segment = view['flows'][0]['ref'].split(':')[0]
        for hour in range(25):
            at = START+hour*HOUR
            rows = [dict(event(i, at, 443 if hour < 24 else 8443), id=f'{segment}:{i+1}',
                         category='flows') for i in range(60)]
            bases, reviews, _ = analyze_hour(rows, at, at+HOUR, list(p.baselines.values()))
            p.baselines.update({r['id']:r for r in bases})
            p.reviews.update({r['id']:r for r in reviews})
        view = snapshot(p)
        assert len(view['group']['samples']) == 25
        assert view['group']['scope'] == ['192.0.2.1', 'eth0', 'zeek-conn', 'flow']
        change, = view['changes']
        assert change['label'] == 'New TCP port 8443' and change['hours'] == 24
        for review in p.reviews.values():
            review['facts']['eligible_hours'] = 23
        assert not snapshot(p)['changes']
    finally:
        p.close()
        db.close()


@pytest.mark.skipif(not which('node'), reason='Node not installed')
def test_start_times_qualify_once_in_replay():
    flows, _ = _project([retained(i) for i in range(5)], START, START+HOUR, None, set())
    page = dict(schema='megalodon-stories-v1', start=START-166*HOUR, end=START+HOUR,
                group=None, flows=flows, changes=[], gaps=[], names=[])
    harness = """
const assert=require('node:assert/strict');
globalThis.document={getElementById:()=>({tagName:'DIV'})};
globalThis.MutationObserver=function(){};
"""
    checks = """
return {checked,rhythms};})();
const {checked,rhythms}=storyDeck;
const page=checked(JSON.parse(process.argv[1]));
const {flows,start,end}=page;
assert.equal(rhythms(flows,start,end-3500).length,0);
const [hit]=rhythms([...flows,flows[0]],start,end);
assert.equal(hit.median,60000000);
assert.equal(hit.spread,0);
assert.equal(hit.rows.length,5);
flows[0].interface='other';
assert.equal(rhythms(flows,start,end).length,0);
flows[0].interface='eth0';
flows[0].first=flows[0].first.replace(':00.000000',':10.000000');
assert.equal(rhythms(flows,start,end).length,0);
page.gaps=['bad\\nrecord'];
assert.throws(()=>checked(page));
"""
    subprocess.run(['node', '-e', harness+STORIES_JS.split(' let data=null')[0]+checks,
                    json.dumps(page)], check=True, timeout=10)


def test_packet_query_requires_a_qualified_receipt():
    from megalodon.intel_stories import _NAMES
    db = sqlite3.connect(':memory:')
    try:
        db.executescript("""
            CREATE TABLE events(id, observed_at, src_ip);
            CREATE TABLE detections(id, event_id, rule_id, evidence_json);
            CREATE TABLE ingestion_run_events(run_id, event_id);
            CREATE TABLE ingestion_runs(id, source, receipt_version, status, termination_reason);
            INSERT INTO events VALUES(1,'2026-10-01T00:00:00Z','192.0.2.1');
            INSERT INTO detections VALUES(5,1,'DGA_DOMAIN','{}');
            INSERT INTO ingestion_run_events VALUES(3,1);
            INSERT INTO ingestion_runs VALUES(3,'jsonl',2,'completed','source_exhausted');
        """)
        assert not db.execute(_NAMES, (128,)).fetchall()
        db.execute('UPDATE ingestion_runs SET receipt_version=3')
        assert db.execute(_NAMES, (128,)).fetchone()[0] == 5
        db.execute('UPDATE detections SET evidence_json=zeroblob(32769)')
        assert not db.execute(_NAMES, (128,)).fetchall()
    finally:
        db.close()


@pytest.mark.skipif(not which('node'), reason='Node not installed')
def test_new_destination_and_country_require_24_matching_eligible_hours():
    harness = """
const assert=require('node:assert/strict');
globalThis.document={getElementById:()=>({tagName:'DIV'})};
globalThis.MutationObserver=function(){};
"""
    checks = """
return novelty;})();
const g={scope:['192.0.2.2','eth0','zeek-conn','flow']};
const samples=Array.from({length:25},(_,i)=>({at:i*3600,eligible:true,count:20}));
const flows=samples.flatMap(s=>Array.from({length:20},(_,n)=>({
 src:g.scope[0],interface:g.scope[1],source:g.scope[2],producer:null,at:s.at+n*160,
 dst:s.at<86400?'192.0.2.3':'192.0.2.4',country:s.at<86400?'DE':'FR',ref:'test'
})));
const leads=storyDeck(flows,g,samples);
assert.deepEqual(leads.map(r=>r.label),['Destination 192.0.2.4','Country estimate FR']);
assert.equal(leads[0].hours,24);
assert.deepEqual(storyDeck(flows.slice(1),g,samples),[]);
samples[0].eligible=false;
assert.deepEqual(storyDeck(flows,g,samples),[]);
"""
    subprocess.run(['node', '-e', harness+STORIES_JS.split(' function comparison(')[0]+checks],
                   check=True, timeout=10)


@pytest.mark.parametrize('producer', ['Zeek 8.0.10, unqualified producer (#445)', 'Zeek 8.0.12, unqualified producer (#445)'])
def test_explicit_session_projection_stays_out_of_primary_flows(producer):
    from megalodon.flow_ingestion import normalize_zeek

    _, flow = normalize_zeek({'ts': START, 'uid': 'syntheticA', 'duration': 3, 'proto': 'tcp',
                              'id.orig_h': '192.0.2.1', 'id.resp_h': '198.51.100.2',
                              'id.orig_p': 32100, 'id.resp_p': 443, 'orig_ip_bytes': 200,
                              'resp_ip_bytes': 400, 'orig_pkts': 2, 'resp_pkts': 2})
    session = dict(fields=dict(flow['data'], completed=False), kind='conn', producer=producer,
                   interface='eth0', session='b'*32)

    def entry(n, **changes):
        return ('sensor_logs', SEGMENT, dict(id=n, source='zeek-session', observed_at=utc(START),
                                             data=json.dumps(dict(session, **changes))))

    rows = [retained(0), entry(2), entry(3), entry(4, producer='unknown'),
            entry(5, kind='dns', fields={'qtype': 1}), entry(6, unexpected='private')]
    sessions, gaps = [], set()
    flows, names = _project(rows, START, START+HOUR, None, gaps, sessions=sessions)
    assert len(flows) == 1 and flows[0]['source'] == 'zeek-conn' and not names
    assert gaps and sessions == [dict(at=START, ref=SEGMENT+':2', src='192.0.2.1',
                                     dst='198.51.100.2', port=443, protocol='TCP',
                                     interface='eth0', producer=producer)]


@pytest.mark.skipif(not which('node'), reason='Node not installed')
def test_atlas_missing_source_is_distinct_from_empty_filter():
    from megalodon.dashboard_incident_atlas import ATLAS_JS
    hook = ATLAS_JS.split("if(typeof storyDeck!=='undefined')")[1].split(';')[0]
    context = STORIES_JS.split(" function context(){")[1].split(' let expire;')[0]
    harness = """
const assert=require('node:assert/strict');
let atlas=null;
const storyDeck={incidents:days=>atlas=days};
const state={source:'eu'},rows=[{source:'rl'}],matches=[],tally=()=>[];
const fromDay=()=>'',through=0,day=()=>'',dateRange=()=>'',bars=()=>{},card=(...args)=>args[2];
function refresh(){""" + hook + """}
function context(){""" + context + """
refresh();
assert.equal(context(),'No source loaded');
state.source='all';refresh();
assert.equal(context(),'No reports in view');
"""
    subprocess.run(['node', '-e', harness], check=True, timeout=10)


@pytest.mark.skipif(not which('node'), reason='Node is required to exercise replay')
def test_story_overview_replay_limits_and_empty_state():
    from pathlib import Path

    subprocess.run([which('node'), str(Path(__file__).with_name('intel_replay.cjs'))],
                   input=STORIES_JS, text=True, check=True, timeout=15)
