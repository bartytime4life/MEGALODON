import json
import re
import shutil
import subprocess

import pytest

from megalodon.dashboard_assets import DASHBOARD_CSS, DASHBOARD_JS
from megalodon.dashboard_data_style import DATA_STYLE_CSS, DATA_STYLE_JS


def test_data_style_is_the_last_presentation_layer():
    assert DASHBOARD_CSS.endswith(DATA_STYLE_CSS)
    assert DATA_STYLE_JS in DASHBOARD_JS
    assert DASHBOARD_JS.index(DATA_STYLE_JS) < DASHBOARD_JS.rindex('bootstrap();')


def test_data_style_never_hides_or_moves_data():
    # Colours, rules and numerals only: no cell is hidden, emptied or relaid.
    for forbidden in ('display:none', 'display: none', 'visibility', 'content:', 'opacity: 0',
                      'opacity:0', 'position:', 'position :', '!important'):
        assert forbidden not in DATA_STYLE_CSS, forbidden
    # Any motion is opt-in for people who have not asked for reduced motion.
    motion = DATA_STYLE_CSS.split('@media (prefers-reduced-motion: no-preference)')
    assert len(motion) == 2 and 'transition' not in motion[0] and 'animation' not in DATA_STYLE_CSS
    # Panel-specific meter and progress sizes keep winning.
    for rule in re.findall(r'^[^{\n]*\b(?:meter|progress)\b[^{\n]*\{', DATA_STYLE_CSS, re.M):
        assert rule.startswith((':where(.shell)', '.clamav-row', '.room-bars', '#ki-categories')), rule


def test_data_style_script_is_read_only():
    for forbidden in ('fetch(', 'XMLHttpRequest', 'innerHTML', 'textContent=', 'textContent =',
                      'localStorage', 'sessionStorage', 'setInterval', 'setTimeout', 'remove()', 'eval('):
        assert forbidden not in DATA_STYLE_JS, forbidden
    assert set(re.findall(r"setAttribute\('([a-z-]+)'", DATA_STYLE_JS)) == {'data-num', 'data-quiet'}


SCRIPT = r'''
const vm=require('node:vm'),assert=require('node:assert/strict'),fs=require('node:fs');
const code=fs.readFileSync(0,'utf8');
function cell(tag,text){return {tagName:tag,textContent:text,attrs:{},nodeType:1,
  setAttribute(k,v){this.attrs[k]=v;},removeAttribute(k){delete this.attrs[k];},closest(){return null;}};}
function table(head,rows,extra){
  const h=head.map(t=>cell('TH',t)),body=rows.map(r=>({children:r.map(([tag,t])=>cell(tag,t))}));
  return {head:h,body,isConnected:true,closest:s=>extra&&extra.closest?extra.closest(s):null,
    querySelector:s=>extra&&extra.span?{}:null,
    querySelectorAll(s){
      if(s==='tbody tr')return body;
      if(s==='thead tr:last-child > *')return h;
      if(s==='[data-num],[data-quiet]')return [...h,...body.flatMap(r=>r.children)].filter(c=>num(c)||quiet(c));
      return [];}};}
const apps=table(['App','Processes','CPU','Disk'],[
  [['TH','MEGALODON'],['TD','1'],['TD','0.1%'],['TD','12.5 MiB/s']],
  [['TH','Zeek'],['TD','0'],['TD','0%'],['TD','0 B/s']],
  [['TH','Nmap'],['TD','—'],['TD','—'],['TD','—']]]);
const mixed=table(['Observed','Bytes','Record'],[
  [['TD','2026-09-06T15:00:02Z'],['TD','1,300'],['TD','Inspect 152']],
  [['TD','2026-09-06T15:00:01Z'],['TD','140'],['TD','Inspect 151']]]);
const words=table(['Source','Kind'],[[['TD','192.0.2.10'],['TD','DNS']],[['TD','8.8.8.8'],['TD','0 records returned']]]);
const layout={span:true};
const spanned=table(['A','B'],[[['TD','1'],['TD','0']]],layout);
const findings=table(['Count'],[[['TD','0']]],{closest:s=>s==='#room-findings-table'});
const tables=[apps,mixed,words,spanned,findings];
const num=c=>'data-num' in c.attrs,quiet=c=>'data-quiet' in c.attrs;
let frames=[],observed=null,notify;
const root={querySelectorAll:s=>s==='table'?tables:[]};
const context={document:{getElementById:id=>id==='workspace-content'?root:null},
  requestAnimationFrame:f=>frames.push(f),
  MutationObserver:class{constructor(f){notify=f;}observe(target,options){observed=options;}}};
vm.runInNewContext(code,context);
assert.equal(frames.length,1);frames.shift()();
assert.ok(observed.childList && observed.characterData && observed.subtree);
// Columns of readings align right, header included; row labels do not.
assert.deepEqual(apps.head.map(num),[false,true,true,true]);
assert.deepEqual(apps.body[0].children.map(num),[false,true,true,true]);
// A dash is a gap, not a reading: the column stays numeric and the dash dims.
assert.deepEqual(apps.body[2].children.map(num),[false,true,true,true]);
assert.deepEqual(apps.body[1].children.map(quiet),[false,true,true,true]);
assert.deepEqual(apps.body[0].children.map(quiet),[false,false,false,false]);
assert.deepEqual(apps.body[2].children.map(quiet),[false,true,true,true]);
// Times, addresses, protocols, buttons and sentences never right-align.
assert.deepEqual(mixed.head.map(num),[false,true,false]);
assert.deepEqual(words.head.map(num),[false,false]);
assert.equal(quiet(words.body[1].children[1]),false);
// Spanned tables are left exactly as their panel drew them.
assert.deepEqual(spanned.body[0].children.map(num),[false,false]);
assert.deepEqual(findings.body[0].children[0].attrs,{});
function refresh(t,type='childList'){
  const target={nodeType:1,closest:()=>t};
  notify([{type,target},{type,target}]);
  assert.equal(frames.length,1);
  frames.shift()();
}
// Replacing all readings must not leave the old alignment on persistent headers.
const previous=apps.body.splice(0);
refresh(apps);
assert.ok(!apps.head.some(num));
apps.body.push(...previous);
refresh(apps);
assert.deepEqual(apps.head.map(num),[false,true,true,true]);
// A span can change in place without replacing any rows or text.
assert.deepEqual([...observed.attributeFilter].sort(),['colspan','rowspan']);
layout.span=false;
refresh(spanned,'attributes');
assert.ok(spanned.head.every(num) && quiet(spanned.body[0].children[1]));
layout.span=true;
refresh(spanned,'attributes');
assert.ok(!spanned.head.some(num));
assert.ok(spanned.body[0].children.every(c=>!num(c)&&!quiet(c)));
layout.span=false;
spanned.body[0].children[1].textContent='unknown';
refresh(spanned);
assert.deepEqual(spanned.head.map(num),[true,false]);
console.log('ok');
'''


def test_data_style_tags_reading_columns_and_quiet_zeros():
    node = shutil.which('node')
    if node is None:
        pytest.skip('Node unavailable')
    result = subprocess.run([node, '-e', SCRIPT], input=DATA_STYLE_JS, text=True,
                            capture_output=True, timeout=30, check=False)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == 'ok'


def test_data_style_script_bails_out_without_a_browser():
    node = shutil.which('node')
    if node is None:
        pytest.skip('Node unavailable')
    script = ("const vm=require('node:vm'),fs=require('node:fs');const code=fs.readFileSync(0,'utf8');"
              "for(const c of [{},{document:{getElementById:()=>null}},"
              "{document:{getElementById:()=>({querySelectorAll:()=>[]})}}])vm.runInNewContext(code,c);"
              "console.log(JSON.stringify('ok'))")
    result = subprocess.run([node, '-e', script], input=DATA_STYLE_JS, text=True,
                            capture_output=True, timeout=30, check=False)
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout) == 'ok'
