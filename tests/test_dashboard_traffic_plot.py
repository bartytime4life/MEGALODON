"""Exercise the shipped traffic plot with synthetic records and no HTTP server."""
import shutil
import subprocess

import pytest

from megalodon.dashboard_assets import DASHBOARD_JS, INDEX_HTML


def test_traffic_plot_selection_and_evidence_states():
    assert 'id="traffic-cursor" min="1" max="24"' in INDEX_HTML
    assert 'aria-describedby="traffic-guide"' in INDEX_HTML
    node = shutil.which("node")
    if not node:
        pytest.skip("Node is required for traffic plot behavior")
    script = r"""
const assert = require('node:assert/strict');
const nodes = new Map();
function element() {
  return {children: [], dataset: {}, attrs: {}, max: '24',
    setAttribute(k,v) { this.attrs[k] = v; if (k === 'data-manual') this.dataset.manual = v; },
    removeAttribute(k) { delete this.attrs[k]; if (k === 'data-manual') delete this.dataset.manual; },
    append(...items) { this.children.push(...items); },
    replaceChildren(...items) { this.children = items; }};
}
function byId(id) {
  if (!nodes.has(id)) nodes.set(id, element());
  return nodes.get(id);
}
const document = {createElement: element, createElementNS: element};
const displayTime = date => date.toISOString();
const state = {};
const plot = byId('traffic-chart'), cursor = byId('traffic-cursor'), peak = byId('traffic-peak');
const event = (ms, bytes) => ({observed_at: new Date(ms).toISOString(), byte_count: String(bytes)});
const render = (...events) => renderTrafficPlot({events, sampled_events: events.length,
  total_bytes: events.reduce((n,e) => n + BigInt(e.byte_count), 0n)});
render(event(239, 100), event(0, 0), event(24, 1), event(20, 2));
assert.equal(plot.children.length, 24);
assert.equal(cursor.value, '24');
assert.equal(plot.children[0].children.length, 0);
assert.doesNotMatch(plot.children[0].className, /traffic-empty/);
assert.match(plot.children[1].className, /traffic-empty/);
assert.equal(plot.children[2].children[0].attrs.height, '3%');
cursor.value = '3'; cursor.oninput();
assert.match(cursor.attrs['aria-valuetext'], /00:00:00.020Z, 3 bytes, 2 records/);
render(event(0, 0), event(239, 1));
assert.equal(cursor.value, '3');
assert.equal(byId('traffic-volume').textContent, '—');
assert.match(cursor.attrs['aria-valuetext'], /No records/);
cursor.value = '1'; cursor.oninput();
assert.equal(byId('traffic-volume').textContent, '0 B');
peak.onclick();
assert.equal(cursor.value, '24');
render(event(0, 9007199254740993n), event(239, 9007199254740992n));
assert.equal(cursor.value, '1');
render(event(0, 7), event(239, 7));
assert.equal(cursor.value, '24');
renderTrafficUnavailable(true);
assert.equal(plot.children.length, 24);
assert.equal(byId('traffic-freshness').textContent, 'Stale snapshot');
renderTrafficUnavailable(false);
assert.equal(plot.children.length, 0);
assert.ok(cursor.disabled && peak.disabled && !cursor.oninput && !peak.onclick);
assert.equal(cursor.attrs['aria-valuetext'], undefined);
assert.equal(byId('traffic-volume').textContent, '—');
render(event(0, 0));
assert.equal(cursor.value, '24');
assert.ok(peak.disabled && !cursor.disabled);
assert.equal(byId('traffic-volume').textContent, '0 B');
render();
assert.equal(plot.children.length, 0);
assert.ok(cursor.disabled);
function textNode(tag,text='',cls=''){return Object.assign(element(),{tag,textContent:text,className:cls})}
const formatNumber=String;
state.ingestionRuns=[];state.config={refresh_seconds:10};
function compare(bytes){
  renderTraffic({events:[event(0,bytes),event(1,0)],sampled_events:2,total_bytes:bytes,
    first_observed_at:null,last_observed_at:null,protocols:[
      {protocol:'TCP',events:1,bytes},{protocol:'UDP',events:1,bytes:'0'}]});
  return byId('protocol-mix').children.slice(1);
}
const [tcp,udp]=compare('9007199254740993');
assert.equal(tcp.children[1].children[1].max,2);
assert.equal(tcp.children[1].children[2].textContent,'50%');
assert.equal(tcp.children[2].children[2].textContent,'100%');
assert.equal(udp.children[2].children[2].textContent,'0%');
assert.equal(compare('0')[0].children[2].children[1].textContent,'No share');
renderTrafficUnavailable(false);
assert.equal(byId('protocol-mix').children.length,0);
"""
    start = DASHBOARD_JS.index("function formatBytes(value)")
    functions = DASHBOARD_JS[start:DASHBOARD_JS.index("function hasActiveFilters()", start)]
    result = subprocess.run([node, "-"], input=functions + script, text=True,
                            capture_output=True, timeout=10)
    assert result.returncode == 0, result.stderr
