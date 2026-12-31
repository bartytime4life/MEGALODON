"""A tab return must respect three independent polling policies."""

import shutil
import subprocess

import pytest

from megalodon.dashboard_companion import COMPANION_JS
from megalodon.dashboard_heartbeat import HEARTBEAT_JS
from megalodon.dashboard_host_telemetry import HOST_TELEMETRY_JS


def test_stalled_companion_does_not_restart_failed_checks_or_absent_counters():
    node = shutil.which("node")
    if not node:
        pytest.skip("Node required for dashboard scheduling")
    harness = r"""
const vm = require('node:vm'), assert = require('node:assert/strict');
const source = require('node:fs').readFileSync(0, 'utf8');
const nodes = new Map(), listeners = [], timers = new Map(), counts = {};
let seq = 0, now = 100000;
function element() {
  return {dataset:{}, children:[], textContent:'', getAttribute(){}, setAttribute(){},
    addEventListener(){}, replaceChildren(...c){this.children=c;}, append(...c){this.children.push(...c);}};
}
function byId(id) {
  if (!nodes.has(id)) nodes.set(id, element());
  return nodes.get(id);
}
const document = {hidden:false, visibilityState:'visible', getElementById:byId,
  createElement:element, createElementNS:element, querySelectorAll:()=>[],
  addEventListener(name, fn) { if (name === 'visibilitychange') listeners.push(fn); }};
const context = {
  document, byId, workflowToolIds:[], textNode:element, formatRefreshTime:d=>d.toISOString(),
  AbortController, TextEncoder, TextDecoder, localHudLaunch:{}, localPcCountersAvailable:false,
  Date:class extends Date { static now() { return now; } },
  setTimeout(fn, delay) { timers.set(++seq, {fn, at:now+delay}); return seq; },
  clearTimeout(id) { timers.delete(id); },
  async fetch(path) {
    counts[path] = (counts[path] || 0) + 1;
    if (path === '/api/companions') return new Promise(()=>{}); // Ignores cancellation.
    throw Error('synthetic failure');
  }
};
context.window = context;
const settle = () => new Promise(resolve=>setImmediate(resolve));
(async () => {
  await vm.runInNewContext(source, context);
  await settle();
  for (let i=0; i<12; i++) {
    now += 10;
    for (const hidden of [true, false]) {
      Object.assign(document, {hidden, visibilityState:hidden?'hidden':'visible'});
      listeners.forEach(fn=>fn());
      await settle();
    }
  }
  assert.equal(counts['/api/heartbeat'], 1, 'respect the failed check delay');
  assert.equal(counts['/api/companions'], 1, 'do not overlap the stalled read');
  // Cross the first heartbeat retry and the original companion deadline.
  for (let ticks=0; timers.size; ticks++) {
    assert.ok(ticks < 100, 'timer loop');
    const [id, item] = [...timers].sort((a,b)=>a[1].at-b[1].at)[0];
    if (item.at > 112300) break;
    now = item.at;
    timers.delete(id);
    item.fn();
    await settle();
  }
  assert.equal(counts['/api/host-telemetry'] || 0, 0);
  assert.equal(counts['/api/companions'], 2);
  assert.equal(counts['/api/heartbeat'], 2);
})().catch(error=>{ console.error(error); process.exitCode=1; });
"""
    source = "\n;".join((HEARTBEAT_JS, HOST_TELEMETRY_JS, COMPANION_JS, "pollHeartbeat()"))
    subprocess.run([node, "-e", harness], input=source, text=True, check=True, timeout=10)
