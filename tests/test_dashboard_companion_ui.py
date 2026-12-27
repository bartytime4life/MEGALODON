"""The local companion poller keeps tool status and saved counts distinct."""

import shutil
import subprocess

import pytest

from megalodon.dashboard_companion import COMPANION_JS


def test_companion_poller_isolates_a_bad_aggregate_and_preserves_status():
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node unavailable")
    harness = r'''
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const source = fs.readFileSync(0, 'utf8');
const nodes = new Map();
const element = id => {
  if (!nodes.has(id)) nodes.set(id, {
    textContent: '', hidden: false, attributes: {},
    setAttribute(key, value) { this.attributes[key] = value; }
  });
  return nodes.get(id);
};
let visible;
const document = {
  hidden: false, getElementById: element,
  addEventListener(name, callback) { if (name === 'visibilitychange') visible = callback; }
};
let payload = {
  schema: 'megalodon-companion-automation-v1',
  status: {nmap: 'Local collector (127.0.0.1/32) · completed; saved aggregate', clamav: 'Local collector (Downloads) · completed; saved aggregate', osquery: 'waiting'},
  advisory: {clamav: 'Counts are not proof of safety.'},
  results: {nmap: {bad: true}, clamav: {scanned_files: 2}}
};
const calls = [];
const context = {
  localHudLaunch: {}, document, TextEncoder, setTimeout() {},
  fetch: async () => ({ok: true, text: async () => JSON.stringify(payload)}),
  globalThis: {megalodonCompanionRender: {
    nmap() { throw new Error('invalid aggregate'); },
    clamav() { calls.push('clamav'); },
    osquery() { calls.push('osquery'); }
  }}
};
vm.runInNewContext(source, context);
async function settled() { await new Promise(resolve => setImmediate(resolve)); }
(async () => {
  await settled();
  assert.match(element('inventory-automation').textContent, /aggregate rejected/);
  assert.equal(element('inventory-status').textContent, 'Saved aggregate rejected.');
  assert.equal(element('inventory-status').attributes['data-state'], 'warning');
  assert.equal(element('clamav-status').attributes['data-state'], 'ready');
  assert.equal(element('clamav-advisory-wrap').hidden, false);
  assert.equal(element('clamav-advisory').textContent, 'Counts are not proof of safety.');
  payload = {...payload, status: {...payload.status, clamav: 'Scanning configured files; previous aggregate retained until complete'}};
  visible();
  await settled();
  assert.equal(element('clamav-status').attributes['data-state'], 'checking');
  payload = {...payload, status: {...payload.status, clamav: 'Local collector unavailable or rejected; prior aggregate preserved'}};
  visible();
  await settled();
  assert.equal(element('clamav-status').attributes['data-state'], 'warning');
  assert.equal(element('osquery-status').textContent, 'Collection queued.');
  assert.deepEqual(calls, ['clamav']);
  payload = {...payload, results: {}, status: {...payload.status, osquery: 'osquery is not installed'}};
  visible();
  await settled();
  assert.match(element('osquery-status').textContent, /not installed/);
  assert.equal(element('osquery-status').attributes['data-state'], 'warning');
  assert.equal(element('clamav-advisory-wrap').hidden, false);
})().catch(error => { console.error(error); process.exitCode = 1; });
'''
    result = subprocess.run([node, "-e", harness], input=COMPANION_JS, text=True,
                            capture_output=True, timeout=5, check=False)
    assert result.returncode == 0, result.stderr


def test_companion_feed_failure_replaces_the_initial_checking_text():
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node unavailable")
    harness = r'''
const assert = require('node:assert/strict');
const vm = require('node:vm');
const source = require('node:fs').readFileSync(0, 'utf8');
const nodes = new Map();
const element = id => {
  if (!nodes.has(id)) nodes.set(id, {textContent: '', hidden: false, attributes: {}, setAttribute(k, v) { this.attributes[k] = v; }});
  return nodes.get(id);
};
const document = {hidden: false, getElementById: element, addEventListener() {}};
vm.runInNewContext(source, {localHudLaunch: {}, document, TextEncoder, setTimeout() {},
  fetch: async () => ({ok: false, text: async () => ''}), globalThis: {}});
setImmediate(() => {
  for (const id of ['inventory', 'clamav', 'osquery']) {
    assert.equal(element(id + '-status').textContent, 'Local collection status unavailable.');
    assert.equal(element(id + '-status').attributes['data-state'], 'warning');
  }
});
'''
    result = subprocess.run([node, "-e", harness], input=COMPANION_JS, text=True,
                            capture_output=True, timeout=5, check=False)
    assert result.returncode == 0, result.stderr



def test_companion_poll_uses_one_visible_deadline_and_resumes_after_pending_read():
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node unavailable")
    harness = r'''
const assert = require('node:assert/strict');
const vm = require('node:vm');
const source = require('node:fs').readFileSync(0, 'utf8');
let now = 0, ticks = 0, n = 0, toggle, changed, visibility, release;
const timers = new Map(), reads = [], labels = [];
const label = {set textContent(value) {labels.push(value);}};
const history = {open:false, addEventListener(name, fn) { assert.equal(name,'toggle'); toggle=fn; }};
const workspace = {hidden:true};
const document = {
  hidden:false, addEventListener(name, fn) {assert.equal(name,'visibilitychange'); visibility=fn;},
  getElementById(id) {return {'operations-history':history, 'workspace-analysis':workspace,'osquery-automation':label}[id];}
};
const context = {
  localHudLaunch:{}, document, TextEncoder,
  MutationObserver:class {
    constructor(fn) {changed=fn;}
    observe(el) {assert.equal(el,workspace);}
  },
  setTimeout(fn, delay) {timers.set(++n, {fn, at:now+delay}); return n;},
  clearTimeout(id) {timers.delete(id);},
  async fetch(url) {
    assert.equal(url,'/api/companions');
    const started = now;
    reads.push(now);
    if (now === 330000) await new Promise(resolve => {release=resolve;});
    return {ok:true, text:async () => JSON.stringify({
      schema:'megalodon-companion-automation-v1',status:{osquery:String(started)},results:{},advisory:{}
    })};
  }
};
const settle = () => new Promise(resolve => setImmediate(resolve));
async function until(end) {
  await settle();
  for (;;) {
    const due = [...timers.entries()].sort((a,b)=>a[1].at-b[1].at)[0];
    if (!due || due[1].at > end) break;
    assert.ok(++ticks < 100);
    timers.delete(due[0]); now=due[1].at; due[1].fn();
    await settle();
  }
  now=end;
}
(async () => {
  vm.runInNewContext(source, context);
  await until(300000);
  const idleTicks = ticks;
  workspace.hidden=false; changed();
  await until(314900);
  history.open=true; toggle();
  await until(315000);
  console.log({idleTicks, reads});
  assert.equal(idleTicks,0,'no timers should run behind the closed review');
  assert.deepEqual(reads,[314900],'opening should replace the previous deadline');
  changed(); // A second visibility notification must not reset the deadline.
  await until(329900);
  assert.deepEqual(reads,[314900,329900]);
  document.hidden=true; visibility();
  assert.equal(timers.size,0);
  await until(330000);
  document.hidden=false; visibility();
  await settle();
  assert.equal(timers.size,0,'wait for completion before scheduling another read');
  workspace.hidden=true; changed();
  workspace.hidden=false; changed();
  await until(331000);
  assert.equal(reads.length,3,'no overlap during the pending read');
  release(); await settle();
  assert.deepEqual(reads,[314900,329900,330000,331000],'one fresh read after return');
  assert.deepEqual(labels,['Collector · 314900','Collector · 329900','Collector · 331000']);
  assert.equal(timers.size,1);
  history.open=false; toggle();
  await until(631000);
  assert.equal(timers.size,0);
  assert.equal(reads.length,4);
})().catch(error => {console.error(error); process.exitCode=1;});
'''
    result = subprocess.run([node, "-e", harness], input=COMPANION_JS, text=True,
                            capture_output=True, timeout=5, check=False)
    assert result.returncode == 0, result.stdout + result.stderr
