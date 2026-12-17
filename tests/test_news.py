"""Synthetic public editions. No publisher, model, live inventory or host operations."""
import json
from pathlib import Path
import shutil
import subprocess
from threading import Event
from types import SimpleNamespace

import pytest

from megalodon import execution_boundary, news
from megalodon.knowledge_sources import approved_url, license_identity

LICENSE = b'fictional terms'
POLICY = news.CATALOG['kev']


def row(n=1):
    return dict(cveID=f'CVE-2026-{n:04}', dateAdded='2026-12-15', vulnerabilityName='Demo <title> T1071.004',
                vendorProject='Fictional', product='Demo', shortDescription='private text never retained',
                references='https://untrusted.invalid/')


def bundle(*entries):
    return json.dumps(dict(catalogVersion='2026.12.15', count=len(entries), vulnerabilities=entries)).encode()


@pytest.fixture
def desk(tmp_path, installer_fixture_ancestry):
    replies = {POLICY['terms']: LICENSE, POLICY['url']: bundle(row())}
    calls = []
    now = [1800000000]

    def download(url, limit, tag, *, stop):
        assert tag is None and stop is library.stop and approved_url(url)
        calls.append((url, limit))
        return replies[url], None

    library = SimpleNamespace(root=tmp_path / '.local/share/megalodon/knowledge', clock=lambda: now[0],
                              downloader=download, stop=Event(),
                              seed={'sources': {'kev': {'license_sha256': license_identity('kev', LICENSE)}}})
    service = news.NewsDesk(library)
    yield SimpleNamespace(service=service, replies=replies, now=now, calls=calls, home=tmp_path)
    library.stop.set()
    if service.worker:
        service.worker.join(3)


def refresh(desk):
    desk.service.action({'action': 'news-check'})
    desk.service.worker.join(5)
    value = desk.service.snapshot()
    assert not value['busy']
    return value


def test_daily_news_preserves_edition_scope_and_marks_only_reviewed_ids(desk):
    service = desk.service
    for _ in range(3):
        service.tick()
    assert service.snapshot()['hours'] == 0 and not desk.calls and not service.path.exists()
    status = refresh(desk)
    assert desk.calls == [(POLICY['terms'], 262144), (POLICY['url'], 16*1024**2)]
    assert status['total'] == 1 and not status['failed'] and status['fresh_ids'] is None
    item = status['rows'][0]
    assert item['techniques'] == ['T1071.004'] and item['products'] == ['Demo']
    assert item['url'] == news.KEV_LINK + row()['cveID'] and item['vendors'] == ['Fictional']
    assert service.path.stat().st_mode & 0o777 == 0o600
    assert all(x not in service.path.read_text() for x in ('private text', 'untrusted.invalid', 'fictional terms'))
    assert news.read_items(desk.home) == status['rows']
    with pytest.raises(ValueError):
        service.action({'action': 'news-check'})
    mark = {'action': 'news-seen', 'generation': status['generation']}
    assert not service.action(mark)['fresh_ids']
    service.action(dict(action='news-schedule', hours=6))
    desk.replies[POLICY['url']] = bundle(row(), row(2))
    desk.now[0] += 6 * 3600 - 1
    service.tick()
    assert len(desk.calls) == 2
    desk.now[0] += 1
    service.tick()
    service.worker.join(5)
    assert len(desk.calls) == 4
    assert news.NewsDesk(service.library).snapshot()['fresh_ids'] == [row(2)['cveID']]
    with pytest.raises(ValueError):
        service.action(mark)
    desk.now[0] -= 100
    assert service.snapshot()['clock_error']
    service.tick()
    assert len(desk.calls) == 4


def test_policy_change_fails_before_catalog_and_preserves_previous_rows(desk):
    status = refresh(desk)
    desk.now[0] += news.MINIMUM
    desk.replies[POLICY['terms']] = b'new terms'
    failed = refresh(desk)
    assert failed['failed'] and failed['rows'] == status['rows'] and failed['fetched'] == status['fetched']
    assert desk.calls[-1][0] == POLICY['terms'] and len(desk.calls) == 3
    desk.replies[POLICY['terms']] = LICENSE
    desk.replies[POLICY['url']] = b'invalid'
    desk.now[0] += news.MINIMUM
    assert refresh(desk)['generation'] == status['generation']


def test_closed_requests_and_stage0(desk, monkeypatch):
    for body in [dict(action='news-check', url=POLICY['url']), dict(action='news-check', source='usn'),
                 dict(action='news-schedule', hours=True), dict(action='news-schedule', hours=1),
                 dict(action='news-seen', generation=''), dict(action='news-match', generation='')]:
        with pytest.raises(ValueError):
            desk.service.action(body)
    monkeypatch.setattr(execution_boundary, '_stage0_selected', True)
    with pytest.raises(execution_boundary.Stage0Denied):
        desk.service.action({'action': 'news-check'})
    assert not desk.calls and not desk.service.path.exists()


def test_tampered_cache_cannot_select_a_destination_or_activate_an_unknown_schedule(desk):
    refresh(desk)
    path = desk.service.path
    saved = json.loads(path.read_bytes())
    for obj in (saved | dict(hours=True), saved | dict(hours=1), saved | dict(rows=[saved['rows'][0] | dict(url='https://invalid.invalid/')])):
        path.write_text(json.dumps(obj))
        with pytest.raises(ValueError):
            desk.service.tick()
    path.chmod(0o644)
    with pytest.raises(ValueError):
        news.read_items(desk.home)
    assert len(desk.calls) == 2


def test_download_cap_and_day_order():
    rows = [row(n) for n in range(150)]
    rows[0]['dateAdded'] = '2026-12-16'
    page = news.parse_kev(bundle(*rows))
    assert page['total'] == 150 and len(page['rows']) == 100
    assert page['rows'][0]['id'] == rows[0]['cveID']
    for key in ['usn', 'abb', 'cisco', 'microsoft', 'ncsc', 'certeu', 'cisa']:
        assert not approved_url(news.CATALOG[key]['url'])


@pytest.mark.parametrize('raw', [b'', b'{}', b'[]', b'{"test":1,"test":2}', bundle(row(), row()),
                                bundle(row() | dict(vendorProject='\n')), bundle(row() | dict(dateAdded='2026-02-29')),
                                bundle(row() | dict(product='X'*121)), bundle(row() | dict(cveID='CVE-2026-444')),
                                bundle(row()).replace(b'"count": 1', b'"count": 0, "count": 1'),
                                bundle(row()).replace(b'"count": 1', b'"count": true')])
def test_ambiguous_or_invalid_source(raw):
    with pytest.raises(ValueError):
        news.parse_kev(raw)


def test_explicit_exact_match_and_missing_sources(desk, monkeypatch):
    from megalodon import binary_integrity, epss
    status = refresh(desk)
    perform = dict(action='news-match', generation=status['generation'])
    for name, expected in [('demo-tools', []), ('demo', [row()['cveID']])]:
        monkeypatch.setattr(binary_integrity, '_read_small', lambda _: (
            'Package: pkg-a\nSource: '+name+' (1.2)\nStatus: install ok installed\n\n'
            'Package: demo\nStatus: deinstall ok config-files\n'))
        monkeypatch.setattr(epss, 'lookup', lambda ids, folder: dict(
            edition=dict(score_date='2026-12-16',model_version='v1'),
            scores=[dict(cve=ids[0], epss=0.0)],gaps=[]))
        result = desk.service.action(perform)
        assert result['matches'] == expected and result['epss']['scores'] == {row()['cveID']: 0.0}
        assert 'pkg-a' not in json.dumps(result) and 'pkg-a' not in desk.service.path.read_text()

    def absent(*args, **kwargs):
        raise OSError('sensitive path')
    monkeypatch.setattr(binary_integrity, '_read_small', absent)
    monkeypatch.setattr(epss, 'lookup', absent)
    result = desk.service.action(perform)
    assert result['matches'] is None and result['epss'] is None
    assert len(desk.calls) == 2


def test_dashboard_edition_and_action_state():
    from megalodon.dashboard_assets import INDEX_HTML, DASHBOARD_JS
    from megalodon.dashboard_news import NEWS_HTML, NEWS_JS
    assert NEWS_HTML in INDEX_HTML and NEWS_JS in DASHBOARD_JS
    assert not any(s in NEWS_JS for s in ('innerHTML', 'localStorage', 'setInterval', 'window.open'))
    if not shutil.which('node'):
        pytest.skip('Node unavailable')
    proc = subprocess.run(['node', str(Path(__file__).with_name('news_browser.cjs'))],
                          input=NEWS_JS, text=True, capture_output=True, check=False, timeout=8)
    assert proc.returncode == 0, proc.stderr


def test_real_knowledge_service_dispatches_only_explicit_requests(tmp_path, installer_fixture_ancestry):
    from megalodon.knowledge import KnowledgeLibrary
    calls = []

    def download(url, limit, tag, *, stop):
        calls.append(url)
        return b'unknown terms', None

    service = KnowledgeLibrary(tmp_path, downloader=download)
    try:
        assert service.news.snapshot()['hours'] == 0
        assert not calls
        service.action({'action': 'news-check'})
        service.news.worker.join(5)
        assert service.news.snapshot()['failed'] and calls == [POLICY['terms']]
        assert not service.snapshot()['error']
        assert service.snapshot()['state'] == 'ready'
    finally:
        service.close()


def test_single_flight_and_stop_prevent_publication(desk):
    started = Event()
    finish = Event()

    def slow(url, limit, tag, *, stop):
        started.set()
        finish.wait(3)
        return desk.replies[url], None

    desk.service.library.downloader = slow
    try:
        desk.service.action({'action':'news-check'})
        assert started.wait(3)
        assert desk.service.snapshot()['busy']
        with pytest.raises(ValueError):
            desk.service.action({'action':'news-check'})
    finally:
        desk.service.library.stop.set()
        finish.set()
        desk.service.worker.join(3)
    with pytest.raises(ValueError):
        news.read_items(desk.home)
