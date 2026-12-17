"""EPSS scores: offline fixtures in FIRST's daily file format. The scores here are made up; nothing is fetched."""
from __future__ import annotations

from datetime import datetime, timezone
import gzip
import json

import pytest

from megalodon import cli, epss, knowledge_sources

NOW = datetime(2026, 12, 17, 12, tzinfo=timezone.utc)
ROWS = 'CVE-2024-3400,0.94300,0.99990\nCVE-2021-44228,0.94400,0.99995\nCVE-2023-0001,0.00043,0.11200\n'


def scores(rows=ROWS, date='2026-12-16', version='v2026.06.15'):
    return f'#model_version:{version},score_date:{date}T12:55:00Z\ncve,epss,percentile\n{rows}'.encode()


def test_a_gzip_file_is_kept_and_looked_up_highest_first(tmp_path):
    result = epss.import_file(_saved(tmp_path, gzip.compress(scores())), folder=tmp_path / 'kept', now=NOW)
    edition = result['edition']
    assert (edition['model_version'], edition['score_date'], edition['rows']) == ('v2026.06.15', '2026-12-16', 3)
    assert edition['origin'] == dict(kind='file', name='scores.csv.gz')
    for name in (edition['scores_file'], 'edition.json'):
        assert oct((tmp_path / 'kept' / name).stat().st_mode & 0o777) == '0o600'
    found = epss.lookup(['cve-2023-0001', 'CVE-2021-44228', 'CVE-2099-12345'], folder=tmp_path / 'kept', now=NOW)
    assert [(r['cve'], r['epss']) for r in found['scores']] == [('CVE-2021-44228', 0.944), ('CVE-2023-0001', 0.00043),
                                                                 ('CVE-2099-12345', None)]
    assert found['gaps'] == ['1 of 3 CVE IDs are not scored in this edition']
    assert found['edition']['attribution'] == epss.ATTRIBUTION
    assert 'does not establish safety' in found['note']


def test_an_old_edition_says_so(tmp_path):
    epss.keep(scores(date='2026-12-01'), origin=dict(kind='file', name='x'), folder=tmp_path, now=NOW)
    gaps = epss.lookup(['CVE-2024-3400'], folder=tmp_path, now=NOW)['gaps']
    assert gaps == ['the kept scores are from 2026-12-01, 16 days ago: scores change daily']


@pytest.mark.parametrize('raw, message', [
    (b'cve,epss,percentile\nCVE-2024-3400,0.9,0.9\n', 'does not start with'),
    (scores().replace(b'cve,epss,percentile', b'cve,score'), 'columns'),
    (scores('CVE-2024-3400,1.5,0.9\n'), 'outside 0 to 1'),
    (scores('CVE-2024-3400,nan,0.9\n'), 'not CVE,score,percentile'),
    (scores('GHSA-xxxx,0.1,0.1\n'), 'not CVE,score,percentile'),
    (scores('CVE-2024-3400,0.1,0.1\nCVE-2024-3400,0.2,0.2\n'), 'repeats CVE-2024-3400'),
    (scores(date='2026-02-30'), 'calendar date'),
    (gzip.compress(scores())[:-20], 'truncated gzip'),
    (b'\x1f\x8bnot gzip at all', 'not valid gzip'),
    (scores('').rstrip(b'\n'), 'no rows'),
])
def test_a_malformed_file_is_refused_whole(tmp_path, raw, message):
    with pytest.raises(epss.EpssError, match=message):
        epss.keep(raw, origin=dict(kind='file', name='x'), folder=tmp_path, now=NOW)
    assert not (tmp_path / 'edition.json').exists()


def test_a_decompression_bomb_is_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(epss, 'MAX_TEXT_BYTES', 1000)
    bomb = gzip.compress(scores('CVE-2024-3400,0.1,0.1\n' + ' ' * 10000))
    with pytest.raises(epss.EpssError, match='decompresses past'):
        epss.parse(bomb)


def test_a_changed_kept_edition_is_refused(tmp_path):
    kept = tmp_path / epss.keep(scores(), origin=dict(kind='file', name='x'), folder=tmp_path, now=NOW)['scores_file']
    kept.write_bytes(gzip.compress(scores(ROWS.replace('0.00043', '0.90000'))))
    with pytest.raises(epss.EpssError, match='do not match their recorded SHA-256'):
        epss.lookup(['CVE-2023-0001'], folder=tmp_path, now=NOW)
    kept.chmod(0o644)
    with pytest.raises(epss.EpssError, match='mode-600'):
        epss.lookup(['CVE-2023-0001'], folder=tmp_path, now=NOW)


def test_a_failed_refresh_keeps_the_previous_edition(tmp_path, monkeypatch):
    first = epss.keep(scores(), origin=dict(kind='file', name='x'), folder=tmp_path, now=NOW)
    real = epss._write

    def failing(path, data):
        if path.name == 'edition.json':
            raise OSError('disk full')
        real(path, data)
    monkeypatch.setattr(epss, '_write', failing)
    with pytest.raises(OSError):
        epss.keep(scores(ROWS.replace('0.00043', '0.90000')), origin=dict(kind='file', name='y'), folder=tmp_path,
                  now=NOW)
    monkeypatch.setattr(epss, '_write', real)
    found = epss.lookup(['CVE-2023-0001'], folder=tmp_path, now=NOW)
    assert found['scores'][0]['epss'] == 0.00043 and found['edition']['sha256'] == first['sha256']
    second = epss.keep(scores(ROWS.replace('0.00043', '0.90000')), origin=dict(kind='file', name='y'),
                       folder=tmp_path, now=NOW)
    assert sorted(p.name for p in tmp_path.glob('scores*')) == [second['scores_file']]


def test_every_gzip_member_is_read(tmp_path):
    head, tail = scores().split(b'CVE-2023-0001')
    two = gzip.compress(head) + gzip.compress(b'CVE-2023-0001' + tail)
    assert len(epss.parse(two)['scores']) == 3
    with pytest.raises(epss.EpssError, match='data after its gzip stream'):
        epss.parse(gzip.compress(scores()) + b'junk')


def test_nothing_kept_and_bad_ids_are_errors(tmp_path):
    with pytest.raises(epss.EpssError, match='no EPSS edition is kept here'):
        epss.lookup(['CVE-2024-3400'], folder=tmp_path, now=NOW)
    with pytest.raises(epss.EpssError, match='not a CVE ID'):
        epss.lookup(['CVE-24-1'], folder=tmp_path, now=NOW)


def test_cve_ids_are_read_out_of_a_saved_notice(tmp_path):
    notice = tmp_path / 'usn.json'
    notice.write_text(json.dumps(dict(id='USN-0000-1', cves_ids=['CVE-2024-3400', 'cve-2023-0001'],
                                      description='also fixes CVE-2024-3400')))
    assert epss.cves_in(notice) == ['CVE-2024-3400', 'CVE-2023-0001']


def test_update_uses_only_the_fixed_allowlisted_address(tmp_path):
    asked = []

    def fetch(url, limit):
        asked.append((url, limit))
        return gzip.compress(scores()), None
    result = epss.update(folder=tmp_path, now=NOW, fetch=fetch)
    assert asked == [(epss.URL, epss.MAX_DOWNLOAD_BYTES)]
    assert result['edition']['origin'] == dict(kind='download', url=epss.URL, fetched_at='2026-12-17T12:00:00Z')
    assert knowledge_sources.approved_url(epss.URL)
    assert knowledge_sources.approved_url(epss.URL.replace('current', '2026-12-16'))
    assert not knowledge_sources.approved_url(epss.URL.replace('current', '2026-12-16') + '?x')
    assert not knowledge_sources.approved_url(epss.URL.replace('empiricalsecurity.com', 'example.test'))


def test_update_falls_back_to_the_dated_daily_files(tmp_path):
    asked = []

    def fetch(url, limit):
        asked.append(url)
        if url.endswith('2026-12-16.csv.gz'):
            return gzip.compress(scores()), None
        raise ValueError('Public source is unavailable')
    result = epss.update(folder=tmp_path, now=NOW, fetch=fetch)
    assert asked == [epss.URL, epss.URL.replace('current', '2026-12-17'), epss.URL.replace('current', '2026-12-16')]
    assert result['edition']['origin']['url'].endswith('2026-12-16.csv.gz')
    def refuse(url, limit):
        raise ValueError('Public source is unavailable')
    with pytest.raises(epss.EpssError, match=r'2026-12-15\.csv\.gz: Public source is unavailable'):
        epss.update(folder=tmp_path, now=NOW, fetch=refuse)


def test_the_fetch_worker_follows_only_the_one_epss_hop():
    import urllib.request
    handler = knowledge_sources.EpssRedirect()
    daily = epss.URL.replace('current', '2026-12-16')
    hop = handler.redirect_request(urllib.request.Request(epss.URL), None, 302, 'Found', {}, daily)
    assert hop is not None and hop.full_url == daily
    assert handler.redirect_request(urllib.request.Request(epss.URL), None, 302, 'Found', {},
                                    'https://example.test/epss_scores-2026-12-16.csv.gz') is None
    assert handler.redirect_request(urllib.request.Request(daily), None, 302, 'Found', {}, daily) is None
    assert knowledge_sources.EpssRedirect.max_redirections == 1


def test_overlapping_refreshes_never_remove_the_published_scores(tmp_path, monkeypatch):
    import threading
    first_published, release = threading.Event(), threading.Event()
    real = epss._write

    def slow(path, data):
        real(path, data)
        if path.name == 'edition.json' and threading.current_thread().name == 'A':
            first_published.set()
            release.wait(5)
    monkeypatch.setattr(epss, '_write', slow)
    a = threading.Thread(name='A', target=epss.keep, args=(scores(),),
                         kwargs=dict(origin=dict(kind='file', name='a'), folder=tmp_path, now=NOW))
    a.start()
    assert first_published.wait(5)
    b = threading.Thread(name='B', target=epss.keep, args=(scores(ROWS.replace('0.00043', '0.90000')),),
                         kwargs=dict(origin=dict(kind='file', name='b'), folder=tmp_path, now=NOW))
    b.start()
    b.join(1)          # without the lock B would finish here and remove A's scores; with it, B waits for A
    release.set()
    a.join(5)
    b.join(5)
    found = epss.lookup(['CVE-2023-0001'], folder=tmp_path, now=NOW)
    assert found['scores'][0]['epss'] == 0.9
    assert len(list(tmp_path.glob('scores*.csv.gz'))) == 1


def test_the_command_line_imports_and_looks_up(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(epss, 'DEFAULT_FOLDER', str(tmp_path / 'kept'))
    saved = _saved(tmp_path, scores())
    with pytest.raises(SystemExit) as done:
        cli.entry(['epss', 'import', str(saved)])
    assert done.value.code == 0
    capsys.readouterr()
    with pytest.raises(SystemExit) as done:
        cli.entry(['epss', 'lookup', 'CVE-2024-3400'])
    assert done.value.code == 0 and json.loads(capsys.readouterr().out)['scores'][0]['epss'] == 0.943
    with pytest.raises(SystemExit) as done:
        cli.entry(['epss', 'lookup'])
    assert done.value.code == 2 and 'give one or more CVE IDs' in capsys.readouterr().err


def _saved(tmp_path, raw):
    path = tmp_path / ('scores.csv.gz' if raw[:2] == b'\x1f\x8b' else 'scores.csv')
    path.write_bytes(raw)
    return path


def test_a_verified_edition_is_parsed_once_and_a_changed_file_is_not_answered_from_memory(tmp_path, monkeypatch):
    kept = tmp_path / epss.keep(scores(), origin=dict(kind='file', name='x'), folder=tmp_path, now=NOW)['scores_file']
    parsed = []
    real = epss.parse
    monkeypatch.setattr(epss, 'parse', lambda raw: parsed.append(1) or real(raw))
    epss._PARSED.clear()
    for _ in range(3):
        assert epss.lookup(['CVE-2024-3400'], folder=tmp_path, now=NOW)['scores'][0]['epss'] == 0.943
    assert len(parsed) == 1
    # A description edited after a warm read is still checked against the file.
    meta = tmp_path / 'edition.json'
    original = meta.read_text()
    meta.write_text(original.replace('"score_date": "2026-12-16"', '"score_date": "2026-12-17"'))
    with pytest.raises(epss.EpssError, match='do not match their description'):
        epss.lookup(['CVE-2024-3400'], folder=tmp_path, now=NOW)
    meta.write_text(original)
    assert len(parsed) == 1
    kept.write_bytes(gzip.compress(scores(ROWS.replace('0.94300', '0.10000'))))
    with pytest.raises(epss.EpssError, match='recorded SHA-256'):
        epss.lookup(['CVE-2024-3400'], folder=tmp_path, now=NOW)


def test_the_library_projects_scores_without_local_paths(tmp_path, monkeypatch):
    from megalodon.knowledge import KnowledgeLibrary
    monkeypatch.setattr(epss, 'DEFAULT_FOLDER', str(tmp_path / 'kept'))
    epss.keep(scores(), origin=dict(kind='file', name='private-name.csv'), now=NOW)
    value = KnowledgeLibrary.epss_scores(None, ['CVE-2024-3400', 'CVE-2099-0001'])
    assert set(value['edition']) == {'model_version', 'score_date', 'rows', 'attribution', 'sha256'}
    assert [r['cve'] for r in value['scores']] == ['CVE-2024-3400', 'CVE-2099-0001']
    assert 'private-name' not in json.dumps(value) and str(tmp_path) not in json.dumps(value)
