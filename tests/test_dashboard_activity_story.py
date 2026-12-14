"""Test the exact browser code without a provider, network, or evidence store."""
import shutil
import subprocess

import pytest

from megalodon.dashboard_activity_story import STORY_JS
from megalodon.dashboard_assets import INDEX_HTML, DASHBOARD_JS
from megalodon.dashboard_operations import OPERATIONS_JS


def test_briefing_reuses_one_operations_reader_without_action_controls():
    for prefix in ('ops', 'ai'):
        assert INDEX_HTML.count(f'id="{prefix}-story"') == 1
        assert INDEX_HTML.count(f'id="{prefix}-hint"') == 1
    assert 'AI command center' in INDEX_HTML
    assert INDEX_HTML.index('id="ai-story"') < INDEX_HTML.index('class="ai-review-path"')
    assert DASHBOARD_JS.count(STORY_JS) == 1
    for forbidden in ('fetch(', 'request(', 'innerHTML', 'localStorage', 'setInterval(', 'setTimeout('):
        assert forbidden not in STORY_JS


def test_peak_and_pinned_chart_keep_missing_and_unattributed_data_distinct():
    node = shutil.which('node')
    if not node:
        pytest.skip('Node unavailable')
    helpers = OPERATIONS_JS.split('  const object=v', 1)[1].split(STORY_JS, 1)[0]
    script = r'''
const assert=require('node:assert/strict');
class Element {
  constructor(){
    this.children=[];this.attrs={};this.dataset={};this.style={};this.events={};this.fields={};
  }
  querySelector(key){return this.fields[key]??=new Element();}
  setAttribute(k,v){this.attrs[k]=v;}
  addEventListener(k,f){this.events[k]=f;}
  append(...children){this.children.push(...children);}
  replaceChildren(...children){this.children=children;}
  focus(){this.focused=true;}
}
const elements={}, el=id=>elements[id]??=new Element();
const document={createElement:()=>new Element()};
''' + '  const object=v' + helpers + STORY_JS + r'''
const snap={observed_at:'2026-12-13T00:00:03Z',recording_mode:'packet_metadata',timeline:[]};
function add(j,r,s,u,p){
  const at=new Date(Date.parse('2026-12-12T23:59:05Z')+j*5000).toISOString();
  snap.timeline.push({at,received_bytes:r,sent_bytes:s,unattributed_bytes:u,packets:p});
}
add(-1,9000,0,0,30);add(12,9000,0,0,30);
add(0,0,0,0,0);add(2,10,40,0,8);add(3,0,0,80,2);add(11,15,6,0,2);
const field=k=>el('ops-story').querySelector('[data-story="'+k+'"]');
const frame=storyFrame(snap);
assert.equal(frame.rows.length,12);
assert.equal(storyReading(frame,'total').i,3);
assert.equal(storyReading(frame,'packets').i,2);
assert.match(storyReading(frame,'total').lead,/previous day/);
assert.match(storyReading(frame,'total').change,/30 B more/);
assert.match(storyReading(frame,'total',2).change,/No reading in the previous/);
assert.match(storyReading(frame,'total',11).change,/filling/);
currentStory(snap,'Recent');
const bars=field('bars').children;
assert.equal(bars[0].dataset.mark,'zero');
assert.equal(bars[1].dataset.mark,'missing');
assert.equal(bars[3].children[2].style.height,'100%');
bars[1].events.click();
assert.match(field('lead').textContent,/No reading/);
bars[1].events.keydown({key:'ArrowRight',preventDefault(){}});
assert.equal(bars[2].focused,true);
assert.equal(el('ops-story').dataset.held,'true');
const next={...snap,timeline:snap.timeline.slice(-1)};
currentStory(next,'Paused');
assert.match(field('lead').textContent,/50 B/);
assert.match(field('hint').textContent,/paused/);
field('packets').events.click();
assert.match(field('lead').textContent,/8 packets/);
bars[2].events.keydown({key:'Escape'});
assert.match(field('lead').textContent,/2 packets/);
currentStory({...next,timeline:[]},'Retained');
assert.equal(el('ops-story').hidden,true);
currentStory(snap,'Retained');
bars[3].events.click();
currentStory({...snap,recording_mode:'connection_summaries'},'Recent');
assert.equal(el('ops-story').dataset.held,'false');
assert.match(field('basis').textContent,/not arrival times/);
const copy=JSON.stringify(snap);
add(4,Number.MAX_SAFE_INTEGER,1,0,1);add(3,0,0,33,2);
assert.equal(storyFrame(snap).rows[4],null);
assert.equal(storyFrame(snap).rows[3],null);
previousStory(JSON.parse(copy),'Retained');
assert.equal(el('ai-story').hidden,false);
assert.match(el('ai-story').querySelector('[data-story="mode"]').textContent,/Last snapshot/);
'''
    run = subprocess.run([node, '-'], input=script, text=True, capture_output=True, timeout=10)
    assert run.returncode == 0, run.stderr
