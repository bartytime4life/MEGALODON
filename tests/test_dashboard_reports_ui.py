"""Report interaction and navigation contracts without browser automation."""
import json
import shutil
import subprocess
from collections import Counter
from html.parser import HTMLParser
from pathlib import Path
import pytest
from megalodon.dashboard_assets import INDEX_HTML, DASHBOARD_JS, DASHBOARD_CSS
from megalodon.dashboard_reports import REPORTS_JS


def test_cached_report_workflow_behavior():
    if not shutil.which('node'):
        pytest.skip('Node unavailable')
    from megalodon import dashboard_intelligence

    # Exercise the actual producer when the optional INTEL Stories view is assembled.
    stories = getattr(dashboard_intelligence, 'STORIES_JS', '')
    assert bool(stories) == ('id="ki-stories"' in INDEX_HTML)
    if stories:
        assert stories in DASHBOARD_JS
    result = subprocess.run(
        [shutil.which('node'), str(Path(__file__).with_name('reports_browser.cjs'))],
        input=json.dumps({'code': REPORTS_JS, 'stories': stories}),
        text=True, capture_output=True, timeout=15,
    )
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize('scenario', [
    'automatic-selection', 'removed-selection', 'pending-success',
    'pending-failure', 'document-reselection', 'expired-pending', 'failed-page',
    'obsolete-completion', 'expired-document', 'manual-expired',
])
def test_report_selection_and_page_requests_remain_bound_to_the_current_view(scenario):
    if not shutil.which('node'):
        pytest.skip('Node unavailable')
    result = subprocess.run(
        [shutil.which('node'), str(Path(__file__).with_name('reports_selection_browser.cjs'))],
        input=json.dumps({'code': REPORTS_JS, 'scenario': scenario}),
        text=True, capture_output=True, timeout=15,
    )
    assert result.returncode == 0, result.stderr


def test_reports_and_configuration_are_in_their_own_workspaces():
    class Parse(HTMLParser):
        def __init__(self): super().__init__(); self.stack=[]; self.parents={}; self.ids=[]
        def handle_starttag(self,tag,attrs):
            attrs=dict(attrs)
            if 'id' in attrs: self.ids.append(attrs['id']); self.parents[attrs['id']]=list(self.stack)
            if tag not in {'input','img','meta','link','br','hr','wbr','area','base','col','embed','param','source','track'}: self.stack.append((tag,attrs))
        def handle_endtag(self,tag):
            for i in range(len(self.stack)-1,-1,-1):
                if self.stack[i][0]==tag: del self.stack[i:];break
    p=Parse();p.feed(INDEX_HTML)
    assert not [id for id,count in Counter(p.ids).items() if count>1]
    for id in ['reports-create','reports-save','reports-summary','reports-print','reports-document','week-save']:
        assert [a['id'] for _,a in p.parents[id] if a.get('role')=='tabpanel']==['workspace-reports']
    digest = INDEX_HTML.split('id="weekly-intel"', 1)[1].split('</details>', 1)[0]
    assert 'href="#room-findings-title"' in digest
    assert not any('inert' in attrs for _, attrs in p.parents['room-findings-title'])
    assert 'aria-describedby="week-privacy"' in digest
    assert 'exact UTC times' in digest
    assert 'id="reports-summary" disabled' in INDEX_HTML
    assert 'aria-describedby="reports-summary-preview reports-summary-limit"' in INDEX_HTML
    assert 'Keep full reports private' in INDEX_HTML
    assert 'href="#reports-summary-box"' in INDEX_HTML
    assert 'id="reports-summary-box" tabindex="-1"' in INDEX_HTML
    assert 'hud-export-title' not in p.ids
    assert 'downloadHudExport' not in DASHBOARD_JS
    for id in ['apps-connections-title','apps-setup-cards','storage-disk-title']:
        assert [a['id'] for _,a in p.parents[id] if a.get('role')=='tabpanel']==['workspace-setup','setup-category-storage' if id=='storage-disk-title' else 'setup-category-apps']
    assert 'sandbox="allow-same-origin allow-modals"' in INDEX_HTML
    assert 'id="room-report-preview"' not in INDEX_HTML
    assert 'id="report-scope"' not in INDEX_HTML
    assert 'hud-export-prepare' not in INDEX_HTML
    assert 'Check availability in Home' not in DASHBOARD_JS
    assert "...Object.fromEntries(['core','tshark'" in DASHBOARD_JS
    assert 'innerHTML' not in REPORTS_JS
    assert 'localStorage' not in REPORTS_JS
    assert '/api/host-telemetry' not in REPORTS_JS
    assert '@media(max-width:760px)' in DASHBOARD_CSS
    assert 'reports-desk :focus-visible' in DASHBOARD_CSS


def test_setup_single_renderer_search_and_direct_configuration_anchor():
    from megalodon.dashboard_integrations import APPS_SETUP_JS, INTEGRATIONS_JS

    node = shutil.which("node")
    if not node:
        pytest.skip("Node unavailable")
    # Exercise the production link handler and the card renderer together.
    router = DASHBOARD_JS[DASHBOARD_JS.index("function revealTargetDisclosure("):
                          DASHBOARD_JS.index("function textNode(")]
    script = r"""
const assert = require('node:assert/strict');
const nodes = new Map(), mounts = [], changes = [];
class Element {
  constructor(tag, text = '', style = '') {
    this.tagName = tag.toUpperCase();
    this.textContent = text;
    this.classList = {contains: name => style.split(' ').includes(name)};
    this.children = [];
    this.events = {};
    this.attrs = {};
    this.value = '';
    this.hidden = this.open = false;
  }
  setAttribute(k, v) { this.attrs[k] = String(v); }
  getAttribute(k) { return this.attrs[k]; }
  hasAttribute(k) { return Object.hasOwn(this.attrs, k); }
  querySelectorAll() { return this.children; }
  querySelector(tag) { return this.children.find(n => n.tagName === tag.toUpperCase()); }
  append(...children) {
    this.children.push(...children);
    for (const child of children) if (child.id) nodes.set(child.id, child);
  }
  addEventListener(k, v) { this.events[k] = v; }
  get firstChild() { return this.children[0]; }
  get hash() { return this.href; }
  contains(node) { return this === node || this.children.some(child => child.contains(node)); }
  replaceChildren(...items) { this.children = items; }
  focus() { document.activeElement = this; }
  scrollIntoView() { this.scrolled = true; }
}
const byId = id => {
  if (!nodes.has(id)) nodes.set(id, new Element('div'));
  return nodes.get(id);
};
const document = new Element('document');
const listeners = {};
const window = {location: {hash: ''}, addEventListener(name, fn) {
  if (name === 'hashchange') changes.push(fn);
  listeners[name] = fn;
}};
const heartbeatState = {report: {}, failed: false, byId: new Map()};
function heartbeatStale() { return heartbeatState.failed; }
const workspaceIds = [];
const workspaceFromHash = hash => hash.startsWith('#setup-app-') ? 'setup' : null;
const activateWorkspace = name => assert.equal(name, 'setup');
const textNode = (...args) => new Element(...args);
const installControl = id => new Element('button', id);
const heartbeatLight = () => new Element('i'), heartbeatDetail = () => new Element('span');
const MegalodonControls = {
  ids: ['core','tshark','zeek','suricata','scapy','nftables','clamav','osquery','qwen','nmap','lynis','aide'],
  mount: (parent, id) => mounts.push(id)
};
const filters = byId('apps-setup-filters');
const [all, missing] = ['all', 'missing'].map(value => {
  const chip = new Element('button');
  chip.setAttribute('data-apps-filter', value);
  chip.closest = () => chip;
  filters.append(chip);
  return chip;
});
""" + router + APPS_SETUP_JS + r"""
const search = byId('apps-setup-query');
const visible = () => byId('apps-setup-cards').children.filter(n => !n.hidden);
function type(term) { search.value = term; search.events.input(); }
assert.deepEqual(mounts, MegalodonControls.ids);
for (const [term, count] of [['Ubuntu package',7],['Setup guide',1],['Source build',1],['model download',1],['required runtime',1],['python package',1],['BASELINE',1],['packets',1],['no such app',0]]) {
  type(term);
  assert.equal(visible().length, count, term);
}
assert.match(byId('apps-setup-status').textContent, /No matches/);
const card = byId('setup-app-nmap');
function checkDestination() {
  assert.equal(card.hidden, false, 'linked card must be visible');
  assert.equal(card.open, true);
  assert.equal(document.activeElement, card.querySelector('summary'));
  assert.equal(card.scrolled, true);
  assert.equal(search.value, '');
  assert.equal(all.getAttribute('aria-pressed'), 'true');
  assert.equal(missing.getAttribute('aria-pressed'), 'false');
  assert.deepEqual(mounts, MegalodonControls.ids, 'reuse existing controls');
}
type('qwen');
assert.equal(visible().length, 1);
window.location.hash = '#' + card.id;
changes.forEach(fn => fn({type: 'hashchange'}));
checkDestination();

// Repeating this link does not produce a second hashchange.
card.open = card.scrolled = false;
type('qwen');
filters.events.click({target: missing});
assert.equal(visible().length, 0);
// Follow an actual change row back to its filtered card.
const heartbeatLabels = {red: 'Not found', green: 'Presence observed'};
let rows = [{id: 'nmap', at: '2026-12-12T10:30:00Z', from: 'red', to: 'green'}];
function recentAppChanges() { return rows; }
const list = byId('app-change-list');
const count = byId('app-change-count');
const summary = new Element('summary');
byId('app-changes').append(summary);
window.megalodonAppsRefilter();
assert.equal(count.textContent, '1 app');
const link = list.firstChild.firstChild;
assert.equal(link.href, window.location.hash);
assert.equal(link.children[1].children[2].textContent, 'Presence observed');
assert.equal(link.children[2].dateTime, rows[0].at);
window.megalodonAppsRefilter();
assert.equal(list.firstChild.firstChild, link, 'unchanged observations preserve the link');
link.setAttribute('href', link.href);
link.closest = () => link;
link.focus();
document.events.click({target: link, button: 0, ctrlKey: true});
assert.equal(card.hidden, true, 'modified click leaves the current view alone');
let prevented = false;
document.events.click({target: link, button: 0, preventDefault() { prevented = true; }});
assert.equal(prevented, true, 'preserve focus when the app fragment is already active');
checkDestination();
link.focus();
rows = null;
window.megalodonAppsRefilter();
assert.equal(count.textContent, 'History unavailable');
assert.equal(list.children.length, 0);
assert.equal(document.activeElement, summary);
rows = [];
window.megalodonAppsRefilter();
assert.equal(count.textContent, 'No changes recorded');
// Observations update in place. Neither source can certify the other.
const content = id => byId('setup-app-' + id).querySelector('div');
const facts = id => content(id).querySelector('dl').children.map(pair => pair.querySelector('dd').textContent);
const setup = detail => listeners['megalodon-support-state']({detail});
const tools = heartbeatState.byId;
tools.set('clamav', {installed:'yes', service:'stopped'});
tools.set('scapy', {installed:'yes', service:'standalone'});
tools.set('qwen', {installed:'yes', service:'running'});
tools.set('osquery', {installed:'no', service:'none'});
tools.set('tshark', {installed:'unknown', service:'unknown'});
window.megalodonAppsRefilter();
setup({configured_collectors:['osquery'], model:{selection_state:'none'}, capture:{state:'idle'}});
assert.deepEqual(facts('clamav'), ['Found', 'Not observed', 'Not saved']);
assert.deepEqual(facts('osquery'), ['Not found', 'Not applicable', 'Saved']);
assert.deepEqual(facts('scapy'), ['Found', 'Not tracked']);
assert.deepEqual(facts('qwen'), ['Found', 'Observed', 'Not saved']);
assert.deepEqual(facts('tshark'), ['Unknown', 'Unknown', 'Idle']);
assert.equal(content('scapy').querySelector('div').querySelector('a'), undefined);
for (const [id, target] of [['nmap','inventory'],['clamav','clamav'],['osquery','osquery']]) {
  assert.equal(content(id).querySelector('a').href, '#' + target + '-title');
}
const originalPanel = content('clamav').querySelector('dl');
setup({configured_collectors:['clamav'], model:{selection_state:'restored'}, capture:{state:'failed'}});
heartbeatState.failed = true;
window.megalodonAppsRefilter();
assert.deepEqual(facts('clamav'), ['Unavailable', 'Unavailable', 'Saved']);
assert.deepEqual(facts('qwen'), ['Unavailable', 'Unavailable', 'Saved']);
assert.deepEqual(facts('tshark'), ['Unavailable', 'Unavailable', 'Failed']);
setup({status:'unavailable'});
assert.deepEqual(facts('clamav'), ['Unavailable', 'Unavailable', 'Unavailable']);
heartbeatState.failed = false;
tools.set('clamav', {installed:'yes', service:'running'});
window.megalodonAppsRefilter();
assert.deepEqual(facts('clamav'), ['Found', 'Observed', 'Unavailable']);
setup({});
assert.deepEqual(facts('clamav'), ['Found', 'Observed', 'Unknown']);
assert.equal(content('clamav').querySelector('dl'), originalPanel);
assert.deepEqual(mounts, MegalodonControls.ids);

"""
    result = subprocess.run([node, "-"], input=script, text=True, capture_output=True, timeout=10)
    assert result.returncode == 0, result.stderr
    card = INTEGRATIONS_JS.split('function integrationCard(item)', 1)[1].split('function ', 1)[0]
    assert 'MegalodonControls.mount' not in card
    assert 'installControl(' not in card
    assert "configure.href='#setup-app-'+toolId" in card
