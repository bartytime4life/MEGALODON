"""Closed Help tasks and operator-initiated local context. No service is started."""

import shutil
import subprocess

import pytest

from megalodon.dashboard_assets import INDEX_HTML, DASHBOARD_JS
from megalodon.dashboard_help import HELP_JS


def test_alert_example_separates_retention_from_outcome():
    assert INDEX_HTML.count("How do I read an alert count?") == 1
    assert "564 alerts, 20 retained" in INDEX_HTML
    assert "mark the outcome unknown" in INDEX_HTML


def test_help_tasks_and_reference_disclosures():
    for key, target in (
        ("capture", "support-capture-title"), ("quiet", "help-data"),
        ("file", "file-inspection-title"), ("peer", "ops-lens-title"),
        ("term", "help-glossary"), ("launch", "help-reopen"),
    ):
        assert INDEX_HTML.count(f'id="help-{key}" href="#{target}"') == 1
        assert INDEX_HTML.count(f'id="{target}"') == 1
    for key in ("help-matrix-details", "help-lab-details"):
        assert f'<details class="help-reference" id="{key}">' in INDEX_HTML
    assert 'id="help-search" type="search" maxlength="96"' in INDEX_HTML
    assert INDEX_HTML.count('id="help-search-go"') == 1
    assert HELP_JS in DASHBOARD_JS
    for operation in ('POST', 'localStorage', 'sessionStorage', 'innerHTML', 'setInterval',
                      'fetch(', 'navigator.clipboard', '/api/ai/', '/api/install'):
        assert operation not in HELP_JS


def _node(script):
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node unavailable")
    run = subprocess.run([node, "-"], input="const assert=require('node:assert/strict');\n" +
                         HELP_JS + "\n" + script, text=True, capture_output=True, timeout=10)
    assert run.returncode == 0, run.stderr


def test_reference_index_uses_owned_headings_even_when_details_move_to_evidence():
    assert 'indexHelpReferences(add,el);' in HELP_JS
    _node(r"""
const matrix={id:'defense-matrix',textContent:'Defense Matrix'};
const lab={id:'security-lab-title',textContent:'Why an alert needs evidence'};
const panels={
  'help-matrix-details':{contains:x=>x===matrix,textContent:'A specific rule'},
  'help-lab-details':{contains:x=>x===lab,textContent:'A worked example'},
  [matrix.id]:matrix,[lab.id]:lab
};
const read=()=>{
  const index=[];
  indexHelpReferences((target,title,key)=>index.push([target.id,title,key]),id=>panels[id]);
  return index;
};
assert.deepEqual(read(),[[matrix.id,matrix.textContent,'A specific rule'],
                         [lab.id,lab.textContent,'A worked example']]);
delete panels['help-lab-details'];
assert.deepEqual(read(),[[matrix.id,matrix.textContent,'A specific rule']]);
panels[matrix.id]=lab;
assert.deepEqual(read(),[]);
""")


def test_local_reference_binding_and_untrusted_titles():
    _node(r"""
const row={source:'attack',edition:'v1',identifier:'T1046',title:'<script>fixture</script>',
  excerpt:'Fixture only',context_only:true,url:'https://example.invalid',id:'fixture'};
const result={results:[row]};
assert.equal(helpReferenceRows(result)[0][0],row.title);
for (const invalid of [{}, {results:Array(7).fill(row)}, {results:[{...row,context_only:false}]},
  {results:[{...row,source:''}]}, {results:[{...row,extra:1}]}, {results:[{...row,title:'a'.repeat(2049)}]}])
  assert.throws(()=>helpReferenceRows(invalid));
const calls=[];
let referenceState={available:true,snapshot:{bundle_id:'demo'}};
function decimalReferenceInput(s,max){if(Number(s)>max)throw Error('bound');return Number(s);}
async function requestBoundedJSON(path,limit,options){
  calls.push([path,limit,options]);
  return path.startsWith('/api/knowledge/')?result:{};
}
function validatedReferenceResult(raw,kind,q,snapshot){
  assert.equal(snapshot,referenceState.snapshot);
  assert.deepEqual(q,kind==='port'?{transport:'tcp',port:443}:{number:6});
  return {matches:[{service_name:kind,description:'fixture'}],warning:'Context only',bundle_id:'demo',
    bundle_version:'v1',match_count:1};
}
(async()=>{
  assert.equal((await helpLookup('term & other')).rows[0][0],row.title);
  assert.deepEqual(calls[0],['/api/knowledge/search?q=term%20%26%20other',65536,
    {headers:{'X-Megalodon-Check':'1'}}]);
  assert.equal((await helpLookup('TCP 443')).rows[0][0],'port');
  assert.equal((await helpLookup('protocol 6')).rows[0][0],'protocol');
  assert.equal(calls[1][0],'/api/reference/port?transport=tcp&port=443');
  assert.equal(calls[2][0],'/api/reference/protocol?number=6');
  await assert.rejects(helpLookup('tcp 65536'));
  await assert.rejects(helpLookup('protocol 256'));
  referenceState.available=false;
  await assert.rejects(helpLookup('tcp 443'));
  assert.equal(calls.length,3);
})().catch(e=>{console.error(e);process.exitCode=1});
""")


def test_help_search_latest_revision_wins_and_errors_leave_local_help():
    _node(r"""
function element(tag){
  return {tag,events:{},children:[],value:'',addEventListener(k,f){this.events[k]=f;},
    setAttribute(k,v){this[k]=v;},replaceChildren(){this.children=[];},append(...xs){this.children.push(...xs);}};
}
global.document={createElement:element};
const input=element(),button=element(),hint=element(),results=element();
const calls=[],lookup=term=>new Promise((resolve,reject)=>calls.push({term,resolve,reject}));
const clear=bindHelpLookup(input,button,hint,results,[{id:'help-glossary',title:'Stale',key:'stalecheck'}],lookup);
const edit=v=>{input.value=v;input.events.input();};
const run=v=>{edit(v);return button.events.click();};
(async()=>{
  assert(button.disabled);
  edit('x'.repeat(97)); assert(button.disabled);
  edit('stale');assert(!button.disabled);assert.equal(calls.length,0);
  const a=run('stale'),b=run('other'),c=run('stale');
  calls[2].resolve({caption:'current',rows:[['<img>','test']]});await c;
  calls[1].reject(Error('old'));await b;
  calls[0].resolve({caption:'wrong',rows:[]});await a;
  assert.match(hint.textContent,/current/);
  assert.equal(results.children[0].href,'#help-glossary');
  assert.equal(results.children[1].children[0].textContent,'<img>');
  const d=run('stale'); edit('other');calls[3].reject(Error('stale'));await d;
  assert.equal(hint.textContent,'');assert.equal(results['aria-busy'],'false');
  const e=run('stale');calls[4].reject(Error('sensitive diagnostic'));await e;
  assert.match(hint.textContent,/unavailable/);assert.doesNotMatch(hint.textContent,/sensitive/);
  assert.equal(results.children.length,1);
  const f=run('stale');clear();calls[5].resolve({caption:'late',rows:[]});await f;
  assert(results.hidden);assert.equal(hint.textContent,'');
})().catch(e=>{console.error(e);process.exitCode=1});
""")


def test_help_zeek_presence_never_claims_collection():
    _node(r"""
const status={},tool={light:'red'};
global.document={getElementById:()=>status};
const heartbeatState={report:{},byId:new Map([['zeek',tool]])};
updateHelpPresence(false);assert.match(status.textContent,/not found/);
tool.light='green';tool.installed='yes';updateHelpPresence(false);
assert.match(status.textContent,/collection unverified/);
updateHelpPresence(true);assert.match(status.textContent,/stale/);
heartbeatState.report=null;updateHelpPresence(false);assert.match(status.textContent,/unknown/);
""")
