"""The HUD's Look up panel: its HTTP read, its markup and its script (in a simulated page, not a browser)."""
from __future__ import annotations

from datetime import datetime, timezone
from http.client import HTTPConnection
from http.server import ThreadingHTTPServer
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from threading import Thread
from urllib.parse import quote

import pytest

from megalodon import dashboard, lookup as lk, lookup_http
from megalodon.dashboard import DashboardHandler
from megalodon.dashboard_assets import DASHBOARD_CSS, DASHBOARD_JS, INDEX_HTML
from megalodon.dashboard_lookup import LOOKUP_JS
from megalodon.dashboard_refresh import REVIEW_HELPERS_JS

NOW = datetime(2026, 12, 25, 12, tzinfo=timezone.utc)
HEADERS = {'X-Megalodon-Check': '1'}


def page(value='203.0.113.7'):
    look = lk.Look(value, now=NOW)
    row = lk._row('Incident abc: BRUTE_FORCE', '1 finding.', at='2026-12-25T11:00:00Z', severity='HIGH',
                  command='megalodon timeline show abc', links=lk._links(['/usr/sbin/nginx']))
    answers = dict(incidents=([row] * 14, None, True), responses=([], None, True), checks=([], 'One gap.', None),
                   lists=([], 'None kept.', False), usual=([], None, True))
    places = []
    for key in lk.ASKED['address']:
        title = lk.PLACES[key][0]
        if key == 'traffic':
            places.append(dict(key=key, title=title, state='unreadable', note='Damaged.', total=0, rows=[]))
            continue
        rows, note, whole = answers[key]
        places.append(dict(key=key, title=title, note=note, total=len(rows), rows=rows[:lk.MAX_ROWS],
                           state='found' if rows else {True: 'nothing', None: 'incomplete', False: 'not_kept'}[whole]))
    return dict(schema=lk.SCHEMA, action_authority='none', kind='address', kind_text='address', value=value,
                generated_at='2026-12-25T12:00:00Z', headline=lk._headline(look, places), places=places,
                elsewhere=dict(text='Root keeps its own.', command='sudo megalodon lookup 203.0.113.7'),
                not_searched=lk.NOT_SEARCHED)


@pytest.fixture
def serve(monkeypatch):
    running = []
    monkeypatch.setattr(dashboard, '_tool_management_user', lambda: True)

    def start(provider):
        handler = type('TestLookup', (DashboardHandler,), {'lookups': provider})
        server = ThreadingHTTPServer(('127.0.0.1', 0), handler)
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        running.append((server, thread))

        def get(query, headers=HEADERS):
            connection = HTTPConnection(*server.server_address)
            connection.request('GET', '/api/lookup' + query, headers=headers)
            response = connection.getresponse()
            out = response.status, json.loads(response.read())
            connection.close()
            return out
        return get
    yield start
    for server, thread in running:
        server.shutdown()
        server.server_close()
        thread.join()


class Fixed:
    def __init__(self, answer):
        self.answer, self.asked = answer, []

    def find(self, value):
        self.asked.append(value)
        return self.answer


def test_one_value_is_read_for_the_local_hud_only(serve, monkeypatch):
    provider = Fixed(page())
    get = serve(provider)
    assert get('?q=203.0.113.7')[1]['value'] == '203.0.113.7'
    assert get('?q=' + quote('/tmp/a b'))[0] == 200 and provider.asked == ['203.0.113.7', '/tmp/a b']
    assert get('?q=203.0.113.7', {})[0] == 403, 'another site cannot send the header'
    assert serve(None)('?q=203.0.113.7')[0] == 403, 'a HUD that is served to others keeps no lookup'
    status, body = get('?q=10.0.0.0%2F8')
    assert status == 422 and body['error'] == 'look up one address, not a network'
    for query in ('', '?q=a&q=b', '?q=a&x=b', '?x=a'):
        assert get(query)[0] in (400, 422), query
    assert len(provider.asked) == 2, 'nothing refused was looked up'
    monkeypatch.setattr(dashboard, '_tool_management_user', lambda: False)
    assert get('?q=203.0.113.7')[0] == 403, 'nor does a HUD run as root'


def test_one_lookup_at_a_time_and_a_bounded_answer(serve):
    get = serve(Fixed(dict(page(), headline='x' * lookup_http.MAX_REPLY)))
    assert get('?q=x')[0] == 503
    with lookup_http._BUSY:
        assert get('?q=x') == (503, {'error': 'another lookup is running'})
    assert not lookup_http._BUSY.locked()


def test_the_panel_replaces_nothing_and_every_room_links_to_it():
    assert INDEX_HTML.count('id="lookup"') == 1 and '#lookup {' in DASHBOARD_CSS and LOOKUP_JS in DASHBOARD_JS
    evidence = INDEX_HTML.split('id="workspace-analysis"', 1)[1]
    assert evidence.index('id="lookup"') < evidence.index('id="intel-index"')
    assert 'id="lookup-from-address"' in INDEX_HTML and 'id="lookup-from-cve"' in INDEX_HTML
    assert INDEX_HTML.count('#lookup-title') >= 4
    for forbidden in ('innerHTML', 'setInterval', "method:'POST'", 'localStorage', '__'):
        assert forbidden not in LOOKUP_JS
    assert LOOKUP_JS.count('fetch(') == 1


def test_the_dashboard_still_loads_without_the_linux_only_modules():
    """Windows serves the same pages and has no fcntl or pwd."""
    code = ('import sys; sys.modules["fcntl"] = None; sys.modules["pwd"] = None; '
            'import megalodon.dashboard_lookup, megalodon.lookup, megalodon.lookup_http, megalodon.lookup_traffic; '
            'print("ok")')
    done = subprocess.run([sys.executable, '-B', '-c', code], capture_output=True, text=True, timeout=60,
                          cwd=Path(__file__).parent.parent, env=dict(os.environ))
    assert done.stdout.strip() == 'ok', done.stderr


def test_the_script_shows_a_page_follows_links_and_refuses_forged_answers():
    if not shutil.which('node'):
        pytest.skip('Node unavailable')
    done = subprocess.run([shutil.which('node'), str(Path(__file__).with_name('lookup_browser.cjs'))],
                          input=json.dumps(dict(code=REVIEW_HELPERS_JS + LOOKUP_JS, page=page(),
                                                real=lk.lookup('CVE-2024-3094', now=NOW))),
                          text=True, capture_output=True, timeout=20)
    assert done.returncode == 0, done.stderr + done.stdout
