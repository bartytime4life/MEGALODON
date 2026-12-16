"""Check the INTEL incident atlas: cached public lists, the panel, its map document and country data."""
import gzip
from html.parser import HTMLParser
import json
from pathlib import Path
import re
import shutil
import subprocess

import pytest

from megalodon.country_points import POINTS, SOURCE
from megalodon.dashboard_incident_atlas import ATLAS_HTML, ATLAS_JS, MAP_PAGE
from megalodon.incident_atlas import IncidentAtlas, SOURCES, parse_eurepoc, parse_ransomware
from megalodon.knowledge_sources import EUREPOC_URL, RANSOMWARE_URL, approved_url

VICTIMS = json.dumps([
    {'victim': 'Alpha Foundry', 'group': 'groupa', 'country': 'US', 'activity': 'Manufacturing',
     'discovered': '2026-12-14T10:00:00.000000+00:00', 'attackdate': '2026-12-10', 'claim_url': 'http://x.onion/',
     'screenshot': 'https://example.invalid/s.png', 'description': 'secret words', 'url': 'https://example.invalid/'},
    {'victim': 'Alpha Foundry', 'group': 'groupa', 'country': 'US', 'discovered': '2026-12-14T11:00:00+00:00'},
    {'victim': 'No Country', 'group': 'groupb', 'country': '', 'activity': 'Not Found', 'discovered': '2026-12-13 07:00:00'},
    {'victim': 'Bad‮Name', 'group': 'g', 'country': 'US', 'discovered': '2026-12-13'},
    {'victim': 'Undated', 'group': 'g', 'country': 'US'},
    'not an object',
]).encode()
HEADER = ['incident_id', 'name', 'description', 'start_date', 'incident_type', 'receiver_country_alpha_2_code',
          'receiver_category', 'initiator_country', 'source_url', 'initiator_country']


def eurepoc(*rows):
    quote = lambda v: '"' + str(v).replace('"', '""') + '"'
    return ('\r\n'.join(','.join(map(quote, r)) for r in (HEADER, *rows)) + '\r\n').encode()


EUREPOC = eurepoc(
    ['4163', 'State registries disrupted', 'Line one,\n"quoted"', '19.12.2024', 'Disruption;Hijacking with Misuse',
     'UA', 'State institutions / political system', 'Russia', 'https://example.invalid/a', 'Ignored'],
    ['17', 'Two states', '', '03.05.2021', 'Data theft', 'DE;PL;DE;EU', 'Government;Media', 'Not available', '', ''],
    ['18', 'Bad date', '', '2021-05-03', 'x', 'DE', 'x', 'Russia', '', ''],
    ['17', 'Duplicate id', '', '03.05.2021', 'x', 'DE', 'x', 'Russia', '', ''],
)


def test_parsers_keep_display_fields_only():
    rows, skipped = parse_ransomware(VICTIMS)
    assert skipped == 4
    assert rows[0] == dict(source='rl', id='', title='Alpha Foundry', actor='groupa', countries=['US'],
                           category='Manufacturing', date='2026-12-14', note='Reported attack day 2026-12-10')
    assert rows[1]['countries'] == [] and rows[1]['category'] == ''
    rows, skipped = parse_eurepoc(EUREPOC)
    assert skipped == 2
    assert rows[0] == dict(source='eu', id='4163', title='State registries disrupted', actor='Initiator: Russia',
                           countries=['UA'], category='State institutions / political system', date='2024-12-19',
                           note='EuRepoC #4163 · Disruption, Hijacking with Misuse')
    assert rows[1]['countries'] == ['DE', 'PL'] and rows[1]['actor'] == '' and rows[1]['category'] == 'Government, Media'
    text = json.dumps(parse_ransomware(VICTIMS)[0] + parse_eurepoc(EUREPOC)[0])
    for hidden in ('onion', 'example.invalid', 'secret', 'Line one', 'Ignored'):
        assert hidden not in text
    with pytest.raises(ValueError):
        parse_eurepoc(b'incident_id,name\r\n1,x\r\n')
    with pytest.raises(ValueError):
        parse_ransomware(b'{}')


class Clock:
    def __init__(self):
        self.now = 1_800_000_000.0

    def __call__(self):
        return self.now


def service(tmp_path, responses, clock):
    calls = []

    def downloader(url, limit, etag=None, *, stop=None):
        calls.append((url, limit, etag))
        value = responses[url]
        if isinstance(value, Exception):
            raise value
        return value

    atlas = IncidentAtlas(tmp_path, clock=clock, downloader=downloader)
    return atlas, calls


def finish(atlas):
    if atlas.worker:
        atlas.worker.join(timeout=10)


def test_update_caches_privately_and_reloads(tmp_path):
    clock = Clock()
    responses = {RANSOMWARE_URL: (VICTIMS, '"r1"'), EUREPOC_URL: (EUREPOC, '"e1"')}
    atlas, calls = service(tmp_path, responses, clock)
    first = atlas.snapshot(include_token=True)
    assert first['rows'] == [] and re.fullmatch('[a-f0-9]{32}', first['token']) and first['enabled'] is False
    atlas.tick()
    finish(atlas)
    assert not calls
    atlas.action({'action': 'configure', 'enabled': True})
    atlas.tick()
    finish(atlas)
    assert [c[0] for c in calls] == [RANSOMWARE_URL, EUREPOC_URL] and calls[0][2] is None
    value = atlas.snapshot()
    assert 'token' not in value and value['state'] == 'ready'
    assert [r['source'] for r in value['rows']] == ['rl', 'rl', 'eu', 'eu']
    assert value['sources']['rl']['count'] == 2 and value['sources']['eu']['skipped'] == 2
    root = tmp_path / '.local/share/megalodon/incidents'
    assert oct(root.stat().st_mode & 0o777) == '0o700'
    for name in ('state.json', 'rl.json.gz', 'eu.json.gz'):
        assert oct((root / name).stat().st_mode & 0o777) == '0o600'
    assert b'onion' not in gzip.decompress((root / 'rl.json.gz').read_bytes())
    again = IncidentAtlas(tmp_path, clock=clock, downloader=lambda *a, **k: pytest.fail('no download at startup'))
    assert again.snapshot()['rows'] == value['rows']

    # Not due yet: no request. Due later: conditional request with the saved ETag.
    atlas.tick(); finish(atlas)
    assert len(calls) == 2
    clock.now += SOURCES['rl']['every'] + 1
    responses[RANSOMWARE_URL] = (None, '"r1"')
    atlas.tick(); finish(atlas)
    assert calls[-1] == (RANSOMWARE_URL, SOURCES['rl']['limit'], '"r1"')
    assert atlas.snapshot()['sources']['rl']['count'] == 2


@pytest.mark.parametrize('damage', [None, b'bad gzip', gzip.compress(b'[]', mtime=0), gzip.compress(b'null', mtime=0)])
def test_missing_cache_drops_validators_and_rebuilds(tmp_path, damage):
    clock = Clock()
    responses = {RANSOMWARE_URL: (VICTIMS, '"r1"'), EUREPOC_URL: (EUREPOC, '"e1"')}
    atlas, calls = service(tmp_path, responses, clock)
    atlas.action({'action': 'configure', 'enabled': True})
    atlas.tick(); finish(atlas)
    root = tmp_path / '.local/share/megalodon/incidents'
    if damage is None:
        (root / 'rl.json.gz').unlink()
    else:
        (root / 'rl.json.gz').write_bytes(damage)
    clock.now += SOURCES['rl']['every'] + 1
    again, calls = service(tmp_path, responses, clock)
    status = again.state['sources']['rl']
    assert status['retrieved_at'] is None and status['count'] == 0
    assert again.rows['rl'] == [] and status['etag'] is None and status['sha256'] is None
    assert again.state['sources']['eu']['etag'] == '"e1"'
    again.tick(); finish(again)
    assert calls[0] == (RANSOMWARE_URL, SOURCES['rl']['limit'], None)
    assert again.snapshot()['sources']['rl']['count'] == 2 and (root / 'rl.json.gz').exists()
    # An unchanged full payload still rebuilds rows that are missing in memory.
    again.rows['rl'] = []
    again.state['sources']['rl']['checked_at'] = 0
    again.tick(); finish(again)
    assert again.snapshot()['sources']['rl']['count'] == 2


def test_failure_keeps_previous_copy_and_retries_within_an_hour(tmp_path):
    clock = Clock()
    responses = {RANSOMWARE_URL: (VICTIMS, None), EUREPOC_URL: ValueError('redirected')}
    atlas, calls = service(tmp_path, responses, clock)
    atlas.action({'action': 'configure', 'enabled': True})
    atlas.update(); finish(atlas)
    value = atlas.snapshot()
    assert value['sources']['eu']['error'] and value['sources']['rl']['error'] is None
    assert value['sources']['rl']['count'] == 2
    responses[RANSOMWARE_URL] = (b'[]', None)
    clock.now += SOURCES['rl']['every'] + 1
    atlas.update(); finish(atlas)
    value = atlas.snapshot()
    assert value['sources']['rl']['error'] and value['sources']['rl']['count'] == 2, 'an empty list never replaces data'
    before = len(calls)
    clock.now += 3601
    atlas.tick(); finish(atlas)
    assert len(calls) == before + 2


def test_manual_update_respects_publisher_minimum_and_configure(tmp_path):
    clock = Clock()
    atlas, calls = service(tmp_path, {RANSOMWARE_URL: (VICTIMS, None), EUREPOC_URL: (EUREPOC, None)}, clock)
    atlas.action({'action': 'update'}); finish(atlas)
    clock.now += 60
    atlas.action({'action': 'update'}); finish(atlas)
    assert len(calls) == 2, 'ransomware.live caches for 30 minutes, so faster polling is refused'
    value = atlas.action({'action': 'configure', 'enabled': False})
    assert value['enabled'] is False and value['sources']['rl']['next_check_at'] is None
    clock.now += 30 * 86400
    atlas.tick(); finish(atlas)
    assert len(calls) == 2
    for body in ({'action': 'configure', 'enabled': 'no'}, {'action': 'delete'}, {}, {'action': 'configure'},
                 {'action': 'configure', 'every': 60}, {'action': 'configure', 'every': True},
                 {'action': 'configure', 'every': 3600, 'url': 'x'}):
        with pytest.raises(ValueError):
            atlas.action(body)


def test_operator_chooses_how_often_ransomware_live_is_checked(tmp_path):
    clock = Clock()
    atlas, calls = service(tmp_path, {RANSOMWARE_URL: (VICTIMS, None), EUREPOC_URL: (EUREPOC, None)}, clock)
    assert atlas.snapshot()['every'] == 6 * 3600 and atlas.snapshot()['every_choices'] == [3600, 21600, 86400]
    atlas.action({'action': 'configure', 'enabled': True})
    atlas.tick(); finish(atlas)
    value = atlas.action({'action': 'configure', 'every': 3600})
    assert value['every'] == 3600 and value['sources']['rl']['every'] == 3600
    assert value['sources']['eu']['every'] == SOURCES['eu']['every'], 'EuRepoC keeps its weekly schedule'
    clock.now += 3601
    atlas.tick(); finish(atlas)
    assert [c[0] for c in calls] == [RANSOMWARE_URL, EUREPOC_URL, RANSOMWARE_URL]
    again = IncidentAtlas(tmp_path, clock=clock, downloader=lambda *a, **k: pytest.fail('no download at startup'))
    assert again.snapshot()['every'] == 3600, 'the choice is saved on this PC'


def test_only_the_two_fixed_urls_are_approved():
    assert approved_url(RANSOMWARE_URL) and approved_url(EUREPOC_URL)
    for url in (RANSOMWARE_URL + '?x=1', 'https://api.ransomware.live/v2/groups', EUREPOC_URL.replace('download=1', 'download=0'),
                'https://www.threatatlas.live/'):
        assert not approved_url(url)


def test_atlas_panel_is_assembled_in_intel():
    from megalodon.dashboard_assets import DASHBOARD_JS, INDEX_HTML

    intel = INDEX_HTML.split('id="workspace-intel"', 1)[1]
    assert ATLAS_HTML in intel and DASHBOARD_JS.count(ATLAS_JS) == 1
    assert intel.index('id="ki-atlas"') < intel.index('id="ki-directory"'), 'the atlas sits near the top of INTEL'

    class Parts(HTMLParser):
        def __init__(self):
            super().__init__()
            self.links, self.inputs, self.frames = [], [], []

        def handle_starttag(self, tag, attrs):
            {'a': self.links, 'input': self.inputs, 'iframe': self.frames}.get(tag, []).append(dict(attrs))

    parts = Parts()
    parts.feed(ATLAS_HTML)
    assert {link['href'] for link in parts.links} == {
        'https://www.ransomware.live/apidocs', 'https://www.ransomware.live/', 'https://www.ransomware.live/t&c',
        'https://www.threatatlas.live/', 'https://zenodo.org/records/14965395'}
    assert all(link['target'] == '_blank' and link['rel'] == 'noopener noreferrer' for link in parts.links)
    assert [i['type'] for i in parts.inputs] == ['search', 'range', 'checkbox', 'checkbox', 'file', 'file']
    assert parts.frames == [{'id': 'ki-atlas-frame', 'title': parts.frames[0]['title'], 'sandbox': 'allow-scripts allow-same-origin',
                             'referrerpolicy': 'no-referrer', 'hidden': None}]
    assert 'Source: Ransomware.live' in ATLAS_HTML and 'CC BY-NC 4.0' in ATLAS_HTML
    assert not re.search(r'\.(?:href|src)\s*=(?!=)', ATLAS_JS)
    assert ATLAS_JS.count('fetch(') == 1 and "fetch('/api/incidents'" in ATLAS_JS
    for surface in ('XMLHttpRequest', 'innerHTML', 'localStorage', 'sessionStorage', 'window.open',
                    'claim_url', 'screenshot', '.url', 'description'):
        assert surface not in ATLAS_JS


def test_atlas_panel_behaviour_offline():
    node = shutil.which('node')
    if not node:
        pytest.skip('Node unavailable')
    result = subprocess.run([node, str(Path(__file__).with_name('incident_atlas.cjs'))],
                            input=ATLAS_JS, text=True, capture_output=True, timeout=20, check=False)
    assert result.returncode == 0, result.stderr


def test_incident_map_document_uses_only_local_assets():
    from megalodon.dashboard_address_map import ASSETS, asset

    page = MAP_PAGE.decode()
    assert set(re.findall(r'(?:href|src)="([^"]+)"', page)) == {
        '/assets/address-map/maplibre-gl.css', '/assets/address-map/viewer.css',
        '/assets/address-map/incident-viewer.css', '/assets/address-map/incident-viewer.mjs'}
    assert {'incident-viewer.mjs', 'incident-viewer.css', 'country-shapes.geojson'} <= set(ASSETS)
    viewer = asset('incident-viewer.mjs')[1].decode()
    assert 'http' not in viewer.replace("'http://www.w3.org", '') and 'glyphs' not in viewer
    assert re.findall(r"fetch\('([^']+)'", viewer) == ['/assets/address-map/country-shapes.geojson']
    assert "event.source!==parent||event.origin!==window.location.origin" in viewer
    shapes = json.loads(asset('country-shapes.geojson')[1])
    codes = [f['properties']['c'] for f in shapes['features']]
    assert len(codes) == 177 and {'US', 'FR', 'NO', 'DE', 'UA'} <= set(codes)
    assert all(c is None or c in POINTS for c in codes)


def test_country_points_are_bounded_and_pinned():
    assert SOURCE['license'] == 'Public domain' and re.fullmatch('[0-9a-f]{64}', SOURCE['sha256'])
    assert 'ca96624a56bd078437bca8184e78163e5039ad19' in SOURCE['url']
    assert 200 <= len(POINTS) <= 300
    for code, (name, longitude, latitude) in POINTS.items():
        assert re.fullmatch('[A-Z]{2}', code) and 0 < len(name) <= 80
        assert -180 <= longitude <= 180 and -85 <= latitude <= 85


def test_incident_routes_are_local_and_explicit():
    from megalodon import dashboard, intelligence_http

    source = Path(dashboard.__file__).read_text(encoding='utf-8')
    route = source.split("if route.path == '/incident-map' and not route.query:", 1)[1].split('return', 1)[0]
    assert 'map_document=True' in route
    assert "'/api/incidents'}:" in source and "handler.incidents.start()" in source
    http = Path(intelligence_http.__file__).read_text(encoding='utf-8')
    assert http.count("'/api/incidents'") >= 2
