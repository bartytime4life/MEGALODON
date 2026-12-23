"""Use synthetic page DTOs, no service, data store, or model."""
from base64 import b64encode
from hashlib import sha256
import shutil
import subprocess

import pytest

from megalodon.dashboard_assets import DASHBOARD_JS, INDEX_HTML
from megalodon.dashboard_horizon import HORIZON_FACTORY, night_map
from megalodon.dashboard_lenses import LENSES_JS


def javascript(script):
    node = shutil.which("node")
    if not node:
        pytest.skip("Node unavailable")
    result = subprocess.run(
        [node, "-"], input="const assert = require('node:assert/strict');\n" + script,
        capture_output=True, text=True, timeout=15,
    )
    assert result.returncode == 0, result.stderr


def test_single_overview_uses_existing_readers_and_bundled_map():
    assert INDEX_HTML.index('id="horizon"') < INDEX_HTML.index('class="defense-overview"')
    for element in ('horizon', 'desk-findings', 'desk-sensors', 'desk-retention', 'desk-reports'):
        assert INDEX_HTML.count(f'id="{element}"') == 1
    for code in (HORIZON_FACTORY, LENSES_JS):
        assert DASHBOARD_JS.count(code) == 1
        for marker in ('fetch(', 'request(', 'innerHTML', 'localStorage', 'setInterval(', 'XMLHttpRequest'):
            assert marker not in code
    assert INDEX_HTML.count('id="live-connection-table"') == 1
    assert INDEX_HTML.count('class="hz-services"') == 1
    assert 'overview.showMap(p,current()' in DASHBOARD_JS
    assert 'horizonDesk.guide(' in DASHBOARD_JS
    data = night_map()
    assert b64encode(data).decode() not in DASHBOARD_JS
    assert sha256(data).hexdigest() == (
        'd87de751a264e4f8ff69c68de5dab9606daee87a6f15ae743c93200743bd7ec1'
    )


def test_night_map_rejects_missing_and_modified_assets(tmp_path, monkeypatch):
    monkeypatch.setattr('megalodon.dashboard_horizon.files', lambda package: tmp_path)
    assert night_map() == b''
    (tmp_path / 'black-marble-2016.jpg').write_bytes(b'changed')
    assert night_map() == b''


def test_mapped_totals_are_relative_to_local_end_and_unknowns_are_not_invented():
    javascript(HORIZON_FACTORY.split('function createHorizon', 1)[0] + r'''
const place={label:'A, Example',latitude:20,longitude:5};
const a={local:true},b={local:false,location:place},unknown={local:false,location:null};
const flow=(a,b)=>({a,b,a_to_b:{bytes:3},b_to_a:{bytes:8}});
const p={geography:{anchor:{...place,label:'B'}},totals:{truncated:true},
  connections:[flow(a,b),flow(b,a),flow(a,unknown),flow(a,a),flow(b,b)]};
const before=JSON.stringify(p);
const view=horizonPlaces(p,()=>['a_to_b']);
assert.equal(view.count,5);assert.equal(view.placed,2);assert.equal(view.missing,3);
assert.equal(view.groups.length,1);assert.equal(view.limited,true);
assert.equal(view.groups[0].rx,11);assert.equal(view.groups[0].tx,11);
assert.equal(view.groups[0].sent,true);assert.equal(view.groups[0].received,true);
assert.equal(view.groups[0].name,'A');assert.equal(JSON.stringify(p),before);
const back=horizonPlaces({...p,connections:[flow(b,a)]},()=>['b_to_a']).groups[0];
assert.equal(back.rx,3);assert.equal(back.tx,8);assert.equal(back.sent,true);
assert.equal(back.received,false);
const idle=horizonPlaces({...p,geography:{anchor:null}},()=>assert.fail());
assert.equal(idle.missing,5);assert.equal(idle.groups.length,0);
''')


def test_service_hints_count_records_without_relabeling_a_whole_city():
    javascript(HORIZON_FACTORY.split('function createHorizon', 1)[0] + r'''
const place={label:'Example',latitude:20,longitude:5};
const a={local:true,port:51000},b={local:false,location:place,port:443};
const sent={packets:1,bytes:12},idle={packets:0,bytes:0};
const flow=service_hint=>({a,b,a_to_b:sent,b_to_a:idle,protocol:'TCP',service_hint});
const p={geography:{anchor:place},totals:{truncated:true},connections:[
  flow('GitHub'),{...flow('GitHub'),a:b,b:a,a_to_b:idle,b_to_a:sent},
  flow('Google'),flow('not a service'),{...flow('Claude'),b:{...b,location:null}},
  {...flow('Ollama'),a:b,b}, {...flow('ChatGPT'),a_to_b:idle,b_to_a:sent}]};
const result=horizonPlaces(p,()=>[]);
assert.equal(result.groups.length,1);
const g=result.groups[0];
assert.deepEqual([g.count,g.tx,g.rx,result.missing],[5,48,12,2]);
assert.equal(g.hints.caption,'GitHub 2/5');
assert.equal(g.hints.detail,'GitHub 2 · Google 1 · Unknown 2');
assert.equal(result.hints.matched,4);
assert.equal(result.unplaced.detail,'Claude 1 · Unknown 1');
assert.equal(horizonPlaces({...p,geography:{anchor:null}},()=>[]).unplaced.matched,4);
assert.equal(horizonPlaces({...p,recording_mode:'connection_summaries'},()=>[]).hints.matched,0);
assert.equal(horizonService({...flow('GitHub'),protocol:'ICMP'},p),null);
assert.equal(horizonService(flow(['GitHub']),p),null);
assert.equal(horizonService(flow('github.com'),p),null);
''')


def test_tab_charts_keep_selection_identity_and_remove_unavailable_data():
    javascript(r'''
class N{
 constructor(){this.children=[];this.dataset={};this.style={setProperty(k,v){this[k]=v}};this.attrs={}}
 append(...items){this.children.push(...items)}
 get firstChild(){return this.children[0]??null}
 replaceChildren(...items){this.writes=(this.writes||0)+1;this.children=items}
 setAttribute(name,value){this.attrs[name]=value}
 contains(){return false}
 querySelector(){return null}
}
const roots={},document={getElementById:id=>roots[id]??=new N(),createElement:()=>new N()};
const requestAnimationFrame=()=>{};
''' + LENSES_JS + r'''
const content=name=>roots['desk-'+name].children[0],chosen=[],pick=id=>chosen.push(id);
const f=(id,title,observed_at)=>({id,title,severity:'high',observed_at});
const items=[f('second','late','2026-10-21T03:00:00Z'),f('first','<strong>Early</strong>','2026-10-21T01:00:00Z')];
deskLenses.findings(items,'first',false,pick);
const [one,two]=content('findings').children[1].children;
assert.equal(one.dataset.ml,'first');assert.equal(one.attrs['aria-pressed'],'true');
assert.equal(content('findings').children[2].children[0].textContent,items[1].title);
two.onclick();
deskLenses.findings([],null,false,pick);
assert.equal(roots['desk-findings'].hidden,true);assert.equal(roots['desk-findings'].children.length,0);
deskLenses.sensors([{name:'Tool',label:'Review',attention:true,id:'tool'}],pick);
content('sensors').children[1].children[0].onclick();
const report={id:'daily',state:'ready',created_at:'2026-01-01T00:00:00Z',
 summary:{packet_records:0,finding_count:null},coverage:{partial:true}};
deskLenses.reports([report,{...report,id:'expired',state:'expired'}],'daily',pick);
const cards=content('reports').children[1].children;
assert.equal(cards.length,1);assert.match(cards[0].title,/0 packet records, — findings · partial/);
cards[0].onclick();
const p={used_bytes:0,policy:{cap_bytes:100},categories:[
 {id:'n',label:'Unknown',bytes:null,records:null},{id:'a',label:'Empty',bytes:0,records:0}]};
deskLenses.retention(p,String,pick);
const detail=()=>content('retention').children[2].children;
assert.equal(detail()[1].textContent,'0 records');
content('retention').children[1].children[1].children[1].onclick();
assert.equal(detail()[1].textContent,'Count unknown');detail()[3].onclick();
assert.deepEqual(chosen,['second','tool','daily','n']);
deskLenses.retention(null);deskLenses.sensors([],pick);deskLenses.reports([],null,pick);
for(const root of Object.values(roots))assert.equal(root.hidden,true);
const writes=()=>Object.values(roots).map(root=>root.writes);
const before=writes();
deskLenses.findings([],null,false,pick);deskLenses.retention(null);
deskLenses.sensors([],pick);deskLenses.reports([],null,pick);
assert.deepEqual(writes(),before,'repeated empty updates should not rewrite the panels');
deskLenses.findings(items,'first',false,pick);
assert.equal(roots['desk-findings'].hidden,false);
assert.equal(content('findings').children[1].children[0].dataset.ml,'first');
''')


def test_setup_shortcuts_are_navigation_not_configuration_requests():
    for target in ('startup-settings', 'reports-automation', 'setup-category-storage'):
        assert f'href="#{target}"' in INDEX_HTML
        assert INDEX_HTML.count(f'id="{target}"') == 1
    assert "syncView()" in HORIZON_FACTORY
    assert "root.addEventListener('click',syncView)" in HORIZON_FACTORY
    assert 'aria-controls="app-rail"' in INDEX_HTML
