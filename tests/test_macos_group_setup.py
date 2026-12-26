"""Exercise grouped Mac setup without using Homebrew or the system clipboard."""
import json
import re
import shutil
import subprocess

import pytest

from megalodon.dashboard_installers import FORMULAE
from megalodon.dashboard_macos import MACOS_JS, macos_setup
from megalodon.dashboard_signin import SIGNIN_JS
from megalodon.macos_readiness import SCHEMA, TOOL_IDS


def test_mac_group_controls_start_empty_and_disabled():
    html = macos_setup("darwin")
    assert 'id="macos-batch" aria-labelledby="macos-batch-title" hidden' in html
    assert 'id="macos-group-copy" type="button" aria-describedby="macos-batch-command" disabled' in html
    assert set(re.findall(r'id="macos-pick-([^"]+)"', html)) == set(FORMULAE)
    for key in FORMULAE:
        assert (f'<label id="macos-choice-{key}" hidden><input id="macos-pick-{key}" '
                'type="checkbox" autocomplete="off" disabled>') in html


def test_mac_group_command_uses_only_eligible_fixed_keys_and_resets_on_refresh():
    node = shutil.which("node")
    if not node:
        pytest.skip("Node required for Mac setup presentation")
    script = r"""
const assert = require('node:assert/strict');
const {js, html, schema, tools} = JSON.parse(require('node:fs').readFileSync(0,'utf8'));
const nodes = new Map(Array.from(html.matchAll(/ id="([^"]+)"/g), ([,id]) =>
  [id, {textContent:'', removeAttribute(k){delete this[k];}, addEventListener(event, fn) { this[event] = fn; }}]));
const get = id => nodes.get(id);
const check = get('macos-check'), copy = get('macos-group-copy');
const preview = get('macos-batch-command'), feedback = get('macos-batch-feedback');
const pick = id => get('macos-pick-'+id);
const report = {schema, macos_version:'26.7.3', process_arch:'arm64', python_version:'3.14.11',
  sqlite_version:'3.55.0', tools:tools.map(id => ({id,presence:'found'}))};
function set(id, value) { report.tools.find(t=>t.id===id).presence = value; }
let calls=0, ok=true;
const fetch = async (path, options) => {
  calls++;
  assert.equal(path,'/api/macos-readiness');
  assert.equal(options.method,undefined);
  assert.equal(options.headers['X-Megalodon-Check'],'1');
  return {ok, status:401, json:async()=>report};
};
const copied = [], navigator = {clipboard:{writeText:async s=>copied.push(s)}};
require('node:vm').runInNewContext(js, {document:{getElementById:get}, navigator, fetch,
  AbortController, window:{setTimeout,clearTimeout}});
(async()=>{
  await copy.click();
  assert.equal(calls,0);
  await check.click();
  assert.match(get('macos-batch-note').textContent,/All six/);
  assert.equal(get('macos-batch-options').hidden,true);
  set('suricata','unknown');
  await check.click();
  assert.match(get('macos-batch-note').textContent,/unknown/);
  set('clamav','not_seen'); set('zeek','not_seen'); set('ollama','not_seen');
  for (const missing of ['not_seen','unknown']) {
    set('homebrew',missing);
    await check.click();
    assert.equal(get('macos-batch-options').hidden,true);
    assert.equal(pick('clamav').disabled,true);
    await copy.click();
  }
  set('homebrew','found');
  await check.click();
  assert.equal(get('macos-batch-options').hidden,false);
  assert.equal(get('macos-choice-zeek').hidden,false);
  assert.equal(pick('zeek').disabled,false);
  assert.equal(pick('suricata').disabled,true);
  assert.equal(pick('aide').disabled,true);
  assert.equal(copy.disabled,true);
  assert.equal(preview.textContent,'');
  for (const id of ['zeek','aide','suricata','clamav']) {
    pick(id).checked=true;
    pick(id).value='unexpected argument';
    pick(id).change();
  }
  const command='brew install --formula clamav zeek';
  assert.equal(preview.textContent,command);
  assert.equal(copy.disabled,false);
  await copy.click();
  assert.deepEqual(copied,[command]);
  preview.textContent='unexpected command';
  await copy.click();
  assert.deepEqual(copied,[command]);
  pick('zeek').checked=false; pick('zeek').change();
  assert.equal(preview.textContent,'brew install --formula clamav');
  navigator.clipboard=null;
  await copy.click();
  assert.match(feedback.textContent,/manually/);
  // A late clipboard result belongs only to the initiating check and click.
  const single = get('macos-copy-clamav'), note = get('macos-feedback-clamav');
  const writes = [];
  navigator.clipboard = {writeText:()=>new Promise((resolve,reject)=>writes.push({resolve,reject}))};
  const old = single.click();
  await check.click(); // The same recipe is still available after refresh.
  writes[0].resolve(); await old;
  assert.equal(note.textContent,'');
  const first = single.click(), latest = single.click();
  writes[2].resolve(); await latest;
  assert.match(note.textContent,/Copied/);
  writes[1].reject(new Error('delayed refusal')); await first;
  assert.match(note.textContent,/Copied/);
  navigator.clipboard=null;
  await single.click();
  assert.match(note.textContent,/manually/);
  pick('clamav').checked=true; pick('clamav').change();
  let complete;
  navigator.clipboard={writeText:()=>new Promise(resolve=>{complete=resolve;})};
  const pending=copy.click();
  ok=false;
  const refresh=check.click();
  assert.equal(check.disabled,true);
  assert.equal(preview.textContent,'');
  await refresh;
  complete(); await pending;
  assert.equal(feedback.textContent,'');
  assert.equal(get('macos-batch').hidden,true);
  assert.equal(pick('clamav').checked,false);
  assert.equal(copy.disabled,true);
  ok=true;
  await check.click();
  pick('clamav').checked=true; pick('clamav').change();
  report.tools[0].id='unexpected';
  await check.click();
  assert.equal(get('macos-batch').hidden,true);
  assert.equal(preview.textContent,'');
  assert.equal(copy.disabled,true);
  assert.equal(calls,9);
})().catch(error=>{console.error(error);process.exitCode=1;});
"""
    inputs = dict(js=MACOS_JS, html=macos_setup("darwin"), schema=SCHEMA, tools=TOOL_IDS)
    subprocess.run([node, "-e", script], input=json.dumps(inputs), check=True, text=True, timeout=10)


def test_mac_setup_signin_preserves_only_the_fixed_fragment_after_success():
    node = shutil.which("node")
    if not node:
        pytest.skip("Node required for Mac setup sign-in")
    assert 'id="macos-software-title"' in macos_setup("darwin")
    script = r"""
const assert = require('node:assert/strict');
const signin = require('node:fs').readFileSync(0,'utf8');
async function check(hash, status, expected) {
  const nodes = new Map(), requests = [], destinations = [];
  function get(id) {
    if (!nodes.has(id)) nodes.set(id, {
      addEventListener(name, handler) { this[name] = handler; },
      classList:{add(){}, remove(){}}, focus(){}
    });
    return nodes.get(id);
  }
  require('node:vm').runInNewContext(signin, {
    document:{getElementById:get},
    location:{hash, replace:path=>destinations.push(path)},
    fetch:async (path, options)=>{
      requests.push([path, options.method, options.credentials, options.headers['X-Megalodon-Sign-In']]);
      return {ok:status===200, status};
    }
  });
  get('password').value = 'synthetic';
  await get('sign-in-form').submit({preventDefault(){}});
  assert.deepEqual(requests, [['/sign-in', 'POST', 'same-origin', '1']]);
  assert.deepEqual(destinations, expected);
  assert.equal(get('password').value, '');
  if (status !== 200) assert.equal(get('submit').disabled, false);
}
(async ()=>{
  await check('#macos-software-title', 200, ['/#macos-software-title']);
  for (const hash of ['', '#setup-category-apps', '#macos-software-title?next=x', '#//example.invalid']) {
    await check(hash, 200, ['/']);
  }
  await check('#macos-software-title', 401, []);
  await check('#//example.invalid', 429, []);
})().catch(error=>{console.error(error);process.exitCode=1;});
"""
    subprocess.run([node, "-e", script], input=SIGNIN_JS, check=True, text=True, timeout=10)
