"""Check the offline INTEL incident atlas, its map document and its country points."""
from html.parser import HTMLParser
from pathlib import Path
import re
import shutil
import subprocess

import pytest

from megalodon.country_points import POINTS, SOURCE
from megalodon.dashboard_incident_atlas import ATLAS_HTML, ATLAS_JS, MAP_PAGE


def test_atlas_panel_is_assembled_in_intel_without_network_surfaces():
    from megalodon.dashboard_assets import DASHBOARD_JS, INDEX_HTML

    intel = INDEX_HTML.split('id="workspace-intel"', 1)[1]
    assert ATLAS_HTML in intel and DASHBOARD_JS.count(ATLAS_JS) == 1
    assert '<a href="#ki-atlas">Incident atlas</a>' in intel

    class Parts(HTMLParser):
        def __init__(self):
            super().__init__()
            self.links, self.inputs, self.frames = [], [], []

        def handle_starttag(self, tag, attrs):
            values = dict(attrs)
            {'a': self.links, 'input': self.inputs, 'iframe': self.frames}.get(tag, []).append(values)

    parts = Parts()
    parts.feed(ATLAS_HTML)
    assert {link['href'] for link in parts.links} == {
        'https://www.ransomware.live/apidocs', 'https://www.ransomware.live/', 'https://www.ransomware.live/t&c',
        'https://www.threatatlas.live/', 'https://zenodo.org/records/14965395'}
    assert all(link['target'] == '_blank' and link['rel'] == 'noopener noreferrer' for link in parts.links)
    assert [i['type'] for i in parts.inputs] == ['file', 'file', 'search']
    assert [i['accept'] for i in parts.inputs[:2]] == ['.json,application/json', '.csv,text/csv']
    assert parts.frames == [{'id': 'ki-atlas-frame', 'title': parts.frames[0]['title'], 'sandbox': 'allow-scripts allow-same-origin',
                             'referrerpolicy': 'no-referrer', 'hidden': None}]
    assert 'Source: Ransomware.live' in ATLAS_HTML and 'CC BY-NC 4.0' in ATLAS_HTML
    assert not re.search(r'\.(?:href|src)\s*=(?!=)', ATLAS_JS)
    for surface in ('fetch(', 'XMLHttpRequest', 'innerHTML', 'localStorage', 'sessionStorage', 'window.open',
                    'claim_url', 'screenshot', '.url', 'description'):
        assert surface not in ATLAS_JS


def test_atlas_reads_claims_offline():
    node = shutil.which('node')
    if not node:
        pytest.skip('Node unavailable')
    result = subprocess.run([node, str(Path(__file__).with_name('incident_atlas.cjs'))],
                            input=ATLAS_JS, text=True, capture_output=True, timeout=10, check=False)
    assert result.returncode == 0, result.stderr


def test_incident_map_document_uses_only_local_assets():
    from megalodon.dashboard_address_map import ASSETS, asset

    page = MAP_PAGE.decode()
    assert set(re.findall(r'(?:href|src)="([^"]+)"', page)) == {
        '/assets/address-map/maplibre-gl.css', '/assets/address-map/viewer.css',
        '/assets/address-map/incident-viewer.css', '/assets/address-map/incident-viewer.mjs'}
    assert {'incident-viewer.mjs', 'incident-viewer.css'} <= set(ASSETS)
    viewer = asset('incident-viewer.mjs')[1].decode()
    assert 'http' not in viewer and 'fetch(' not in viewer and 'glyphs' not in viewer
    assert "event.source!==parent||event.origin!==window.location.origin" in viewer
    assert viewer.count('window.location.origin') == 3


def test_country_points_are_bounded_and_pinned():
    assert SOURCE['license'] == 'Public domain' and re.fullmatch('[0-9a-f]{64}', SOURCE['sha256'])
    assert 'ca96624a56bd078437bca8184e78163e5039ad19' in SOURCE['url']
    assert 200 <= len(POINTS) <= 300
    for code, (name, longitude, latitude) in POINTS.items():
        assert re.fullmatch('[A-Z]{2}', code) and 0 < len(name) <= 80
        assert -180 <= longitude <= 180 and -85 <= latitude <= 85
    assert POINTS['GB'][0] == 'United Kingdom' and 'FR' in POINTS and 'NO' in POINTS


def test_incident_map_route_is_a_framed_local_document():
    from megalodon import dashboard

    source = Path(dashboard.__file__).read_text(encoding='utf-8')
    route = source.split("if route.path == '/incident-map' and not route.query:", 1)[1].split('return', 1)[0]
    assert 'map_document=True' in route and 'INCIDENT_MAP_PAGE' in route
