"""Task guidance uses current observations without gaining execution authority."""
import json
from html.parser import HTMLParser
from pathlib import Path
import runpy
import shutil
import subprocess

import pytest

from megalodon import dashboard_ai_assets, dashboard_operations
from megalodon.dashboard_assets import DASHBOARD_JS, INDEX_HTML
from megalodon.dashboard_operations import OPERATIONS_JS
from test_dashboard_operations_ui import operations_fixture


class Composition(HTMLParser):
    def __init__(self):
        super().__init__()
        self.parents = []
        self.nodes = {}
        self.links = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if 'id' in attrs:
            self.nodes[attrs['id']] = (tag, attrs, list(self.parents))
        if tag == 'a':
            self.links.append((attrs, list(self.parents)))
        if tag not in {'input', 'img', 'meta', 'link', 'br', 'hr', 'wbr', 'area', 'base', 'col', 'embed', 'param', 'source', 'track'}:
            self.parents.append((tag, attrs))

    def handle_endtag(self, tag):
        for index in range(len(self.parents) - 1, -1, -1):
            if self.parents[index][0] == tag:
                del self.parents[index:]
                break


def test_guidance_precedes_tools_and_uses_existing_read_only_routes():
    page = Composition()
    page.feed(INDEX_HTML)
    assert page.nodes['capture-settings'][0] == 'a'
    assert page.nodes['capture-settings'][1]['href'] == '#support-capture-title'
    assert 'support-capture-title' in page.nodes
    assert 'aria-live' not in page.nodes['capture-status'][1]
    assert list(page.nodes).index('ops-guide') < list(page.nodes).index('support-apps-title')
    assert list(page.nodes).index('ops-guide') < list(page.nodes).index('ops-download')
    for key in ('ops-guide', 'ops-guide-next', 'ops-guide-refresh'):
        assert [attrs['id'] for _, attrs in page.nodes[key][2] if attrs.get('role') == 'tabpanel'] == ['workspace-live']
    links = [attrs['href'] for attrs, parents in page.links if any(attrs.get('class') == 'ops-guide-routes' for _, attrs in parents)]
    assert links == ['#room-findings-title', '#ops-lens-title', '#room-packet-title', '#room-reports-title']
    assert all(target[1:] in page.nodes for target in links)
    assert page.nodes['ops-lens-title'][1]['tabindex'] == '-1'
    _, attrs, parents = page.nodes['room-packet-title']
    assert attrs['tabindex'] == '-1'
    assert any(tag == 'details' and parent.get('id') == 'operations-history' for tag, parent in parents)
    assert 'Sensor observations' in INDEX_HTML
    assert page.nodes['ops-sensor-coverage'][0] == 'details'
    for source in ('suricata_flows', 'suricata_alerts', 'zeek_flows', 'zeek_samples'):
        assert page.nodes[f'ops-sensor-state-{source}'][0] == 'span'
        assert page.nodes[f'ops-sensor-{source}'][0] == 'dd'
    for field in ('status', 'limits', 'alerts', 'mode', 'reason'):
        assert f'ops-sensor-{field}' in page.nodes
    assert 'AI is optional.' in INDEX_HTML
    assert 'aria-live' not in page.nodes['ops-guide'][1], 'routine guidance polling must not announce repeatedly'
    for key in ('ops-assistant-title', 'ops-assistant-status', 'ops-assistant-notices',
                'ops-assistant-coverage', 'ops-assistant-findings', 'ops-assistant-storage'):
        assert any(attrs.get('id') == 'ops-guide' for _, attrs in page.nodes[key][2])
        assert 'aria-live' not in page.nodes[key][1], 'assistant does not repeatedly announce routine polling'
    assert 'hidden' in page.nodes['ops-assistant-notices'][1]
    assert page.nodes['ai-model-roles'][0] == 'details'



def test_briefing_uses_existing_views_and_a_single_change_announcement():
    page = Composition()
    page.feed(INDEX_HTML)
    targets = [attrs['href'] for attrs, parents in page.links
               if any(parent.get('id') == 'ops-assistant-notices' for _, parent in parents)]
    assert targets == ['#ops-lens-title', '#ops-sensor-coverage', '#storage-history-title']
    assert all(link[1:] in page.nodes for link in targets)
    for key in ('brief-why', 'brief-proof', 'brief-unknown'):
        tag, attrs, _ = page.nodes[key]
        assert tag == 'button' and attrs['type'] == 'button'
        assert attrs['aria-controls'] == 'brief-response' and attrs['aria-pressed'] == 'false'
    for key in ('brief-response', 'brief-follow'):
        assert 'hidden' in page.nodes[key][1]
    assert page.nodes['brief-meter'][0] == 'meter'
    tag, attrs, _ = page.nodes['brief-executive']
    assert tag == 'dl' and 'hidden' in attrs and 'aria-live' not in attrs
    for key in ('brief-latest', 'brief-other', 'brief-limit'):
        tag, attrs, parents = page.nodes[key]
        assert tag == 'dd' and 'aria-live' not in attrs
        assert any(parent.get('id') == 'brief-executive' for _, parent in parents)
    assert 'hidden' in page.nodes['brief-other-row'][1]
    assert list(page.nodes).index('ops-guide-next') < list(page.nodes).index('brief-executive')
    assert page.nodes['guide-details'][0] == 'details'
    assert 'open' not in page.nodes['guide-details'][1]
    for key in ('brief-executive', 'brief-follow', 'guide-evidence', 'brief-session'):
        assert any(p.get('id') == 'guide-details' for _, p in page.nodes[key][2])
    for key in ('ops-guide-next', 'ops-guide-refresh', 'ops-assistant-notices', 'brief-history', 'brief-checks'):
        assert not any(tag == 'details' for tag, _ in page.nodes[key][2])
    for area in ('findings', 'coverage', 'storage'):
        _, attrs, parents = page.nodes['trail-' + area]
        assert attrs['role'] == 'img' and 'aria-live' not in attrs and attrs['aria-label']
        assert any(tag == 'a' for tag, _ in parents)
    assert 'hidden' in page.nodes['brief-history'][1]
    assert page.nodes['brief-announce'][1]['aria-live'] == 'polite'
    assert page.nodes['brief-announce'][1]['aria-atomic'] == 'true'


def test_session_patterns_are_optional_and_do_not_add_an_announcement_channel():
    page = Composition()
    page.feed(INDEX_HTML)
    tag, attrs, _ = page.nodes['brief-session']
    assert tag == 'section' and 'hidden' in attrs and 'aria-live' not in attrs
    assert attrs['aria-labelledby'] == 'session-title'
    assert page.nodes['session-breakdown'][0] == 'details'
    assert page.nodes['session-review'][1]['href'] == '#ops-lens-title'
    assert [p['id'] for tag, p in page.nodes['brief-pattern'][2] if tag == 'details'] == ['guide-details']
    for key in ('brief-since', 'brief-pattern', 'session-review', 'session-storage-text', 'session-capture-text',
                'session-coverage-text', 'session-findings-text'):
        _, attrs, parents = page.nodes[key]
        assert any(parent.get('id') == 'brief-session' for _, parent in parents)
        assert 'aria-live' not in attrs and 'role' not in attrs


def test_defense_overview_reaches_existing_workflows():
    page = Composition()
    page.feed(INDEX_HTML)
    assert list(page.nodes).index('page-title') < list(page.nodes).index('operations-title')
    assert list(page.nodes).index('operations-title') < list(page.nodes).index('host-protection-title')
    links = {
        attrs['data-task']: attrs['href'][1:]
        for attrs, parents in page.links
        if any(parent.get('class') == 'defense-entry-grid' for _, parent in parents)
    }
    assert links == {
        'pc': 'host-protection-title', 'network': 'operations-title',
        'findings': 'room-findings-title', 'ai': 'ai-control-title',
    }
    assert all(page.nodes[target][1]['tabindex'] == '-1' for name, target in links.items() if name != 'ai')
    assert any(tag == 'summary' for tag, _ in page.nodes[links['ai']][2])


def test_workspace_fragments_reveal_and_focus_their_target_without_duplicate_activation():
    node = shutil.which('node')
    if node is None:
        pytest.skip('Node unavailable')
    start = DASHBOARD_JS.index('const workspaceIds =')
    end = DASHBOARD_JS.index('const state =', start)
    router = DASHBOARD_JS[start:end] + DASHBOARD_JS[DASHBOARD_JS.index('function byId('):DASHBOARD_JS.index('function textNode(')]
    harness = r'''
const assert = require('node:assert/strict');
const nodes = new Map(), events = {};
let refreshed = 0, focused = null, scrolled = null;
const workspace = id => mock('workspace-' + id, null, 'SECTION');
function mock(id, owner, tagName = 'DIV') {
  const element = {id, tagName, tabIndex: -1, scrollTop: 0, handlers: {}, attributes: {},
    setAttribute(key, value) {this.attributes[key] = value;},
    hasAttribute(key) {return Object.hasOwn(this.attributes, key);},
    closest() {return owner || (this.id.startsWith('workspace-') ? this : null);},
    addEventListener(key, handler) {this.handlers[key] = handler;},
    focus() {focused = this.id;}, scrollIntoView() {scrolled = this.id;}};
  nodes.set(id, element);
  return element;
}
const document = {getElementById: id => nodes.get(id), addEventListener: (key, fn) => {events[key] = fn;}};
const window = {location: {hash: ''}, history: {pushState(_, __, hash) {window.location.hash = hash;}},
  addEventListener: document.addEventListener, MegalodonNetwork: {refresh: () => refreshed++}};
'''
    exercise = r'''
for (const id of workspaceIds) {
  workspace(id).hidden = id !== 'live';
  mock('workspace-tab-' + id);
  nodes.get('workspace-tab-' + id).setAttribute('aria-selected', String(id === 'live'));
}
const scrollport = mock('workspace-content');
const details = mock('timeline-layout', byId('workspace-live'), 'DETAILS');
mock('ops-pulse-title', byId('workspace-live')).parentElement = details;
const history = mock('operations-history', byId('workspace-analysis'), 'DETAILS');
mock('room-packet-title', byId('workspace-analysis'), 'H3').parentElement = history;
mock('ai-control-title', byId('workspace-analysis')).parentElement = mock('ai-control', byId('workspace-analysis'), 'DETAILS');
function clickLink(hash) {
  const link = {getAttribute: () => hash, hasAttribute: () => false};
  events.click({button: 0, target: {closest: () => link}});
}
'''
    # The router installs tab event handlers after all panels are present.
    index = router.index('workspaceIds.forEach((workspace, index)')
    script = harness + router[:index] + exercise + router[index:] + r'''
scrollport.scrollTop = 84;
clickLink('#ai-control-title');
assert.equal(workspaceNavigation.active, 'analysis');
assert.equal(focused, 'ai-control-title');
assert.equal(byId('ai-control').open, true);
assert.equal(byId('workspace-tab-analysis').attributes['aria-selected'], 'true');
scrollport.scrollTop = 50;
window.location.hash = '#ops-pulse-title';
events.hashchange();
assert.equal(workspaceNavigation.active, 'live');
assert.equal(scrollport.scrollTop, 84);
assert.equal(details.open, true);
assert.equal(scrolled, 'ops-pulse-title');
clickLink('#ops-pulse-title');
assert.equal(focused, 'ops-pulse-title');
assert.equal(refreshed, 2, 'repeated anchors do not reactivate the current tab');
window.location.hash = '#workspace-traffic';
events.hashchange();
assert.equal(byId('operations-history').open, true);
assert.equal(scrolled, 'operations-history');
history.open = false;
clickLink('#room-packet-title');
assert.equal(history.open, true);
assert.equal(focused, 'room-packet-title');
window.location.hash = '#room-packet-title';
events.hashchange();
assert.equal(scrolled, 'room-packet-title');
assert.equal(workspaceNavigation.active, 'analysis');
assert.equal(refreshed, 3, 'opening saved packets activates Evidence only once');
assert.equal(workspaceFromHash('#unknown'), null);
assert.equal(workspaceFromHash('#setup-app-zeek'), 'setup');
'''
    result = subprocess.run([node, '-'], input=script, text=True, capture_output=True, timeout=10)
    assert result.returncode == 0, result.stderr


def test_supporting_apps_are_optional_closed_details_with_actions_outside():
    page = Composition()
    page.feed(INDEX_HTML)
    tag, attrs, _ = page.nodes['app-tiles-details']
    assert tag == 'details' and 'open' not in attrs
    assert page.nodes['app-tiles-title'][0] == 'summary'
    assert 'optional tools and status details' in INDEX_HTML
    tile_links = [attrs for attrs, parents in page.links if 'data-app-tile' in attrs and any(attrs.get('id') == 'app-tiles-details' for _, attrs in parents)]
    assert len(tile_links) == 12
    for key in ('support-apps-start', 'support-apps-status'):
        assert not any(attrs.get('id') == 'app-tiles-details' for _, attrs in page.nodes[key][2])


def test_guided_overview_states_retry_and_read_only_behavior():
    node = shutil.which('node')
    if node is None:
        pytest.skip('Node unavailable')
    result = subprocess.run([node, str(Path(__file__).with_name('guided_overview_browser.cjs'))],
                            input=json.dumps(dict(code=OPERATIONS_JS, fixture=operations_fixture())),
                            text=True, capture_output=True, timeout=10)
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize('held, expected', [
    (True, 'General analysis paused'),
    (False, 'Model check needed'),
])
def test_initial_overview_ai_label_matches_binding_before_scripts(monkeypatch, held, expected):
    monkeypatch.setattr(dashboard_ai_assets, 'GENERAL_AI_HELD', held)
    # Evaluate a private copy so the imported module keeps its build-time value.
    overview = runpy.run_path(str(Path(dashboard_operations.__file__)),
                              run_name='megalodon._overview_probe')['DEFENSE_OVERVIEW_HTML']
    assert f'<span id="defense-entry-ai">{expected}</span>' in overview
    assert '__AI_OVERVIEW_STATE__' not in overview


def test_session_followups_are_local_controls_with_existing_review_routes():
    page = Composition()
    page.feed(INDEX_HTML)
    tag, attrs, _ = page.nodes['brief-checks']
    assert tag == 'details' and 'hidden' in attrs and 'aria-live' not in attrs
    routes = {parent['id']: link['href'] for link, parents in page.links
              for tag, parent in parents if tag == 'div' and parent.get('id', '').startswith('check-')}
    assert routes == {
        'check-capture': '#support-capture-title',
        'check-findings': '#ops-lens-title',
        'check-storage': '#storage-history-title',
        'check-coverage': '#ops-sensor-coverage',
    }
    for row, route in routes.items():
        assert route[1:] in page.nodes
        assert 'hidden' in page.nodes[row][1]
        assert 'aria-live' not in page.nodes[row + '-note'][1]
        tag, attrs, parents = page.nodes[row + '-toggle']
        assert tag == 'button' and attrs['type'] == 'button' and attrs['aria-pressed'] == 'false'
        assert any(parent.get('id') == 'brief-checks' for _, parent in parents)
