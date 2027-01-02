"""Live globe uses observed packet directions and bounded geographic source data."""
import json
from html.parser import HTMLParser
import re
from urllib.parse import urlsplit
from pathlib import Path
import shutil
import subprocess

import pytest
from megalodon.dashboard_assets import INDEX_HTML, DASHBOARD_CSS, DASHBOARD_JS
from megalodon.dashboard_live_globe import LIVE_GLOBE_HTML, LIVE_GLOBE_CSS, LIVE_GLOBE_JS
from megalodon.dashboard_globe import GLOBE_HTML
from megalodon.dashboard_horizon import HORIZON_JS


def live_fixture():
    stamp = '2026-09-30T20:10:00Z'
    anchor = dict(latitude=38.5, longitude=-97.5, label='Kansas', country='United States', accuracy_radius_km=None, source='DB-IP City Lite', approximate=True)
    peer = dict(anchor, latitude=51.5, longitude=-0.1, label='London', country='United Kingdom')
    return dict(schema='megalodon-live-connections-v1', generated_at=stamp,
                capture=dict(state='running', interface='eth0', accepted=5, received=5, skipped=0, started_at=stamp, finished_at=None, message='Capture running.'),
                background=dict(enabled=True, state='running', message='Saved background monitoring is running.', session_count=1),
                geography=dict(status='ready', source='DB-IP City Lite', build_date='2026-09-01', updated_at=stamp, anchor=anchor, anchor_checked_at=stamp, message='Local database ready.', attribution_url='https://db-ip.com'),
                totals=dict(active=1, returned=1, unmapped=0, truncated=False, evicted=0, packets=5, bytes=500),
                connections=[dict(id='abcdef1234', protocol='TCP', a=dict(ip='192.168.1.2', port=49152, local=True, location=anchor, location_role='local_exit_anchor'), b=dict(ip='1.1.1.1', port=443, local=False, location=peer, location_role='observed_network_endpoint'), a_to_b=dict(packets=5, bytes=500, last_seen=stamp), b_to_a=dict(packets=0, bytes=0, last_seen=None), first_seen=stamp, last_seen=stamp, active=True, state='recent')],
                limits=dict(idle_seconds=15, retention_seconds=60, max_connections=128, tracked_connections=512))


# Suricata flow summaries keep SCTP; one such row must not blank the globe.
@pytest.mark.parametrize('protocol', ['TCP', 'SCTP'])
def test_live_globe_behavior_and_geometry(protocol):
    node = shutil.which('node')
    if not node:
        pytest.skip('Node unavailable')
    fixture = live_fixture()
    fixture['connections'][0]['protocol'] = protocol
    # About 3 seconds of drawing alone; the limit only stops a hang on a busy machine.
    result = subprocess.run([node, str(Path(__file__).with_name('live_globe_browser.cjs'))], input=json.dumps(dict(code=LIVE_GLOBE_JS, overview=HORIZON_JS, fixture=fixture)), capture_output=True, text=True, timeout=60, check=False)
    assert result.returncode == 0, result.stderr


def test_local_live_globe_composition_preserves_history():
    assert 'id="live-globe"' in INDEX_HTML
    assert INDEX_HTML.count('class="hz-earth"') == 1
    for removed in ("live-land", "live-flows", "live-atlas", "live-globe-stage"):
        assert removed not in LIVE_GLOBE_HTML + LIVE_GLOBE_CSS + LIVE_GLOBE_JS
    assert "requestAnimationFrame" not in LIVE_GLOBE_JS
    assert LIVE_GLOBE_CSS in DASHBOARD_CSS
    assert LIVE_GLOBE_JS in DASHBOARD_JS
    assert GLOBE_HTML in INDEX_HTML
    assert INDEX_HTML.index('id="live-globe"') < INDEX_HTML.index('id="live-globe-history"') < INDEX_HTML.index(GLOBE_HTML)
    assert '<details class="live-globe-history" id="live-globe-history">' in INDEX_HTML
    class GeographyMarkup(HTMLParser):
        def __init__(self):
            super().__init__()
            self.anchors = []
            self.anchor = None
            self.destinations = []
            self.in_destinations = False
        def handle_starttag(self, tag, attrs):
            attrs = dict(attrs)
            if tag == 'a':
                self.anchor = {'attrs': attrs, 'text': ''}
                self.anchors.append(self.anchor)
            if tag == 'p' and attrs.get('id') == 'live-geography-destinations':
                self.in_destinations = True
        def handle_data(self, data):
            if self.anchor is not None:
                self.anchor['text'] += data
            if self.in_destinations:
                self.destinations.append(data)
        def handle_endtag(self, tag):
            if tag == 'a':
                self.anchor = None
            if tag == 'p':
                self.in_destinations = False
    markup = GeographyMarkup()
    markup.feed(LIVE_GLOBE_HTML)
    attribution, = [link for link in markup.anchors if link['text'] == 'DB-IP City Lite']
    assert urlsplit(attribution['attrs']['href']) == urlsplit('https://db-ip.com')
    assert attribution['attrs']['target'] == '_blank'
    assert set(attribution['attrs']['rel'].split()) == {'noopener', 'noreferrer'}
    assert 'aria-describedby="live-geography-destinations"' in LIVE_GLOBE_HTML
    assert 'id="live-geography-disable"' in LIVE_GLOBE_HTML
    assert LIVE_GLOBE_HTML.index('id="live-geography-destinations"') < LIVE_GLOBE_HTML.index('<details class="live-location-detail">')
    description = ''.join(markup.destinations)
    host_tokens = re.findall(r'\b[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+\b', description)
    assert {urlsplit('https://' + token).hostname for token in host_tokens} == {'download.db-ip.com', 'api64.ipify.org'}
    assert 'No captured peer addresses are uploaded.' in description
    assert 'Enable background monitoring' in LIVE_GLOBE_HTML
    assert 'Stop monitoring' in LIVE_GLOBE_HTML
    assert 'innerHTML' not in LIVE_GLOBE_JS
    assert 'localStorage' not in LIVE_GLOBE_JS
    assert 'JSON.stringify({action:' not in LIVE_GLOBE_JS


def test_offscreen_and_history_requests_stop():
    node = shutil.which('node')
    if not node:
        pytest.skip('Node unavailable')
    result = subprocess.run([node, str(Path(__file__).with_name('live_globe_visibility.cjs'))], input=json.dumps(dict(code=LIVE_GLOBE_JS, fixture=live_fixture())), capture_output=True, text=True, timeout=10, check=False)
    assert result.returncode == 0, result.stderr
