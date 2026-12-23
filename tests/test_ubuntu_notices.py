"""Ubuntu security notices: synthetic records in the shape Canonical publishes. Nothing is fetched."""
from __future__ import annotations

from datetime import datetime, timezone
import io
import json
import lzma
import os
import tarfile

import pytest

from megalodon import cve_records, epss, knowledge_sources, results, ubuntu_notices as un, vuln_check as vc
from test_process_network import proc, row, tables
from test_vuln_check import maps, rules, runner

NOW = datetime(2026, 12, 23, 6, tzinfo=timezone.utc)
STATUS = """Package: libssl3t64
Status: install ok installed
Architecture: amd64
Source: openssl
Version: 3.0.13-0ubuntu3.1

Package: curl
Status: hold ok installed
Architecture: amd64
Version: 8.5.0-2ubuntu10.17

Package: libperl5.38t64
Status: install ok installed
Architecture: amd64
Source: perl (5.38.2-3.2ubuntu0.7)
Version: 5.38.2-3.2ubuntu0.7+b1

Package: gone
Status: deinstall ok config-files
Architecture: amd64
Version: 1.0-1

Package: vendor-agent
Status: install ok installed
Architecture: amd64
Version: 9.1
"""


def affected(source, fixed, cves, ecosystem='Ubuntu:24.04:LTS'):
    return dict(package=dict(ecosystem=ecosystem, name=source),
                ranges=[dict(type='ECOSYSTEM', events=[dict(introduced='0'), dict(fixed=fixed)])],
                database_specific=dict(cves_map=dict(ecosystem=ecosystem, cves=[
                    dict(id=c, severity=[dict(type='Ubuntu', score=p)]) for c, p in cves])))


def notice(number, *rows, published='2026-12-22T14:44:19Z', **extra):
    return dict(id=f'USN-{number}-1', published=published, affected=list(rows), **extra)


NOTICES = [
    notice(9001, affected('openssl', '3.0.13-0ubuntu3.2', [('CVE-2026-1001', 'low'), ('CVE-2026-1002', 'medium')]),
           affected('openssl', '3.0.2-0ubuntu1.30', [('CVE-2026-1999', 'high')], 'Ubuntu:22.04:LTS')),
    notice(9002, affected('perl', '5.38.2-3.2ubuntu0.9', [('CVE-2026-2001', 'high')])),
    notice(9003, affected('curl', '8.5.0-2ubuntu10.17', [('CVE-2026-3001', 'medium')])),          # already installed
    notice(9004, affected('gone', '2.0-1', [('CVE-2026-4001', 'high')])),                         # not on disk
    notice(9005, affected('perl', '5.38.2-3.2ubuntu0.9+esm1', [('CVE-2026-5001', 'low')], 'Ubuntu:Pro:24.04:LTS')),
]


def archive(records=NOTICES, *, extra=(), end=True):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode='w') as tar:
        for name, data in [('osv/cve/2026/UBUNTU-CVE-2026-1001.json', b'{}'), *extra,
                           *((f"osv/usn/{r['id']}.json", json.dumps(r).encode()) for r in records)]:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    raw = out.getvalue()
    return lzma.compress(raw if end else raw[:raw.rindex(b'osv/usn/')])


@pytest.fixture
def home(tmp_path):
    return tmp_path / 'home'


def kept(home, records=NOTICES, now=NOW):
    file = home.parent / 'osv-all.tar.xz'
    file.write_bytes(archive(records))
    return un.import_path(file, folder=home / '.local/share/megalodon/ubuntu-notices', release='24.04', now=now)


@pytest.fixture
def ubuntu(tmp_path):
    root = tmp_path / 'root'
    (root / 'var/lib/dpkg/info').mkdir(parents=True)
    (root / 'var/lib/dpkg/status').write_text(STATUS)
    (root / 'var/lib/dpkg/info/libssl3t64:amd64.list').write_text('/usr/lib/x86_64-linux-gnu/libssl.so.3\n')
    (root / 'var/lib/apt/lists').mkdir(parents=True)
    (root / 'var/lib/apt/lists/archive_dists_noble_InRelease').write_text('')
    (root / 'etc').mkdir()
    (root / 'etc/os-release').write_text('NAME="Ubuntu"\nID=ubuntu\nVERSION_ID="24.04"\n')
    (root / 'proc').mkdir()
    return root


def check(root, home, text=''):
    return vc.check(str(root), run=runner(text), release='6.8.0-45-generic', home=home)


@pytest.fixture(autouse=True)
def today(monkeypatch):
    monkeypatch.setattr(un, '_now', lambda: NOW)


def test_the_exact_cves_are_named_by_installed_version(ubuntu, home):
    edition = kept(home)['edition']
    assert (edition['release'], edition['read'], edition['notices']) == ('24.04', 5, 5)
    path = home / '.local/share/megalodon/ubuntu-notices' / un.FILE
    assert oct(path.stat().st_mode & 0o777) == '0o600'
    report = check(ubuntu, home)
    cves = report['cves']
    assert report['gaps'] == [] and cves['state'] == 'compared'
    found = {e['source']: e for e in cves['behind']}
    assert sorted(found) == ['openssl', 'perl'], 'curl has its fix, and only the settings of "gone" remain'
    assert [c['cve'] for c in found['openssl']['cves']] == ['CVE-2026-1002', 'CVE-2026-1001'], 'not 22.04\'s CVE'
    assert found['perl'] == dict(source='perl', packages=['libperl5.38t64'], installed='5.38.2-3.2ubuntu0.7',
                                 fixed='5.38.2-3.2ubuntu0.9', notices=['USN-9002-1'], cves_total=1, cves=[dict(
                                     cve='CVE-2026-2001', priority='high', kev=None, exploitation=None,
                                     automatable=None, epss=None)])
    assert cves['unmatched'] == ['vendor-agent'], 'no notice names it: unknown, not safe'
    assert [e['source'] for e in cves['pro_only']] == ['perl'] and cves['pro_only'][0]['notices'] == ['USN-9005-1']
    assert rules(report) == [('HIGH', 'KNOWN_CVES_PRESENT', 'packages:ubuntu-notices')]
    assert '3 CVEs in 2 installed source packages (perl, openssl), from 2 Ubuntu notices' in \
        report['findings'][0]['detail']
    json.dumps(report)


def test_exploited_comes_first_then_a_public_proof_then_likelihood(ubuntu, home):
    kept(home)
    base = home / '.local/share/megalodon'

    def fetch(url, _limit):
        cve = url.rsplit('/', 1)[1][:-5]
        said = {'CVE-2026-1001': 'active', 'CVE-2026-1002': 'poc'}.get(cve)
        adp = dict(providerMetadata=dict(shortName='CISA-ADP'), metrics=[dict(other=dict(type='ssvc', content=dict(
            options=[dict(Exploitation=said), dict(Automatable='no')])))])
        if said is None:
            raise ValueError('not published')
        return json.dumps(dict(dataType='CVE_RECORD', dataVersion='5.2', cveMetadata=dict(cveId=cve,
                               state='PUBLISHED'), containers=dict(cna={}, adp=[adp]))).encode(), None
    cve_records.lookup(['CVE-2026-1001', 'CVE-2026-1002', 'CVE-2026-2001'], folder=base / 'cve', fetch=fetch)
    epss.keep(b'#model_version:v1,score_date:2026-12-22T00:00:00Z\ncve,epss,percentile\n'
              b'CVE-2026-2001,0.90,0.99\nCVE-2026-1001,0.01,0.10\n', origin=dict(kind='file', name='x'),
              folder=base / 'epss')
    report = check(ubuntu, home)
    assert rules(report) == [('CRITICAL', 'EXPLOITED_CVE_PRESENT', 'package:openssl'),
                             ('HIGH', 'KNOWN_CVES_PRESENT', 'packages:ubuntu-notices')]
    assert report['findings'][0]['cves'] == ['CVE-2026-1001'] and 'USN-9001-1' in report['findings'][0]['detail']
    assert report['findings'][1]['detail'].endswith(
        'first: CVE-2026-1001 (exploited, EPSS 1%), CVE-2026-1002 (proof of concept), CVE-2026-2001 (EPSS 90%)')
    assert report['cves']['evidence']['cve_records'] == dict(kept=2, missing=2)
    assert report['cves']['evidence']['kev'] is None, 'no library kept: KEV is unknown, not "no"'


def test_evidence_is_fetched_for_what_is_here_only_and_in_steps(ubuntu, home, monkeypatch):
    with pytest.raises(un.NoticeError, match='no Ubuntu security notices are kept'):
        un.fetch_evidence(str(ubuntu), running='6.8.0-45', home=home)
    kept(home)
    monkeypatch.setattr(cve_records, 'MAX_FETCH', 2)
    asked = []

    def fetch(url, _limit):
        asked.append(url.rsplit('/', 1)[1][:-5])
        return json.dumps(dict(dataType='CVE_RECORD', dataVersion='5.2', cveMetadata=dict(
            cveId=asked[-1], state='PUBLISHED'), containers=dict(cna={}))).encode(), None
    left = [un.fetch_evidence(str(ubuntu), running='6.8.0-45', home=home, fetch=fetch) for _ in range(3)]
    assert [(r['fetched'], r['remaining']) for r in left] == [(2, 1), (1, 0), (0, 0)]
    assert asked == ['CVE-2026-2001', 'CVE-2026-1002', 'CVE-2026-1001'], 'nothing for installed or Pro-only fixes'


def test_the_kept_kev_catalogue_is_read_without_changing_it(ubuntu, home):
    from megalodon.knowledge import KnowledgeLibrary, kept_kev
    assert kept_kev(home) is None and not home.exists()
    home.mkdir()
    listed = KnowledgeLibrary(home).kev_index()['identifiers'][0]
    folder = home / '.local/share/megalodon/knowledge'
    (folder / ('0' * 32 + '.sqlite')).write_bytes(b'a library being built now')
    before = {p.name: p.stat().st_mtime_ns for p in folder.iterdir()}
    kept(home, [notice(9001, affected('openssl', '3.0.13-0ubuntu3.2', [(listed, 'low'), ('CVE-2026-1002', 'high')]))])
    report = check(ubuntu, home)
    assert rules(report)[0] == ('CRITICAL', 'EXPLOITED_CVE_PRESENT', 'package:openssl')
    assert {c['cve']: c['kev'] for c in report['cves']['behind'][0]['cves']} == {listed: True, 'CVE-2026-1002': None}, \
        'the starter pack holds part of the catalogue, so a CVE it does not list is unknown'
    assert {p.name: p.stat().st_mtime_ns for p in folder.iterdir()} == before


def test_an_exposed_service_is_found_even_when_apt_has_no_lists(ubuntu, home):
    kept(home)
    os.unlink(ubuntu / 'var/lib/apt/lists/archive_dists_noble_InRelease')
    tables(ubuntu, tcp=[row(('0.0.0.0', 443), ('0.0.0.0', 0), '0A', 801)])
    proc(ubuntu, 300, '/usr/sbin/nginx', [801])
    maps(ubuntu, 300, '/usr/lib/x86_64-linux-gnu/libssl.so.3')
    report = check(ubuntu, home)
    assert report['findings'][0]['rule_id'] == 'VULNERABLE_EXPOSED_SERVICE'
    assert report['findings'][0]['packages'] == ['libssl3t64']
    assert len(report['gaps']) == 1 and 'sudo apt update' in report['gaps'][0]


def test_a_machine_that_keeps_no_notices_is_told_so_and_its_findings_still_close(ubuntu, home, tmp_path):
    report = check(ubuntu, home)
    assert report['cves'] == dict(state='unknown', release='24.04', why=un.MISSING)
    assert report['findings'] == [] and report['gaps'] == []
    (ubuntu / 'etc/os-release').write_text('ID=debian\nVERSION_ID="13"\n')
    assert check(ubuntu, home)['cves']['state'] == 'unknown'


@pytest.mark.parametrize('spoil', ['damage', 'release'])
def test_notices_that_can_no_longer_be_read_keep_earlier_cves_open(ubuntu, home, tmp_path, spoil):
    kept(home)
    store = tmp_path / 'results'
    results.keep('vulns', check(ubuntu, home), 1, folder=store)
    if spoil == 'damage':
        path = home / '.local/share/megalodon/ubuntu-notices' / un.FILE
        path.write_bytes(path.read_bytes()[:-30])
    else:
        (ubuntu / 'etc/os-release').write_text('ID=ubuntu\nVERSION_ID="26.04"\n')
    report = check(ubuntu, home)
    assert report['cves']['state'] == 'unknown' and len(report['gaps']) == 1
    results.keep('vulns', report, 0, folder=store)
    record = json.loads((store / 'vulns.json').read_text())
    assert [f['finding']['rule_id'] for f in record['carried']['findings']] == ['KNOWN_CVES_PRESENT']


def test_old_notices_are_a_finding_and_older_ones_never_replace_newer(ubuntu, home, monkeypatch):
    kept(home)
    with pytest.raises(un.NoticeError, match='before the kept ones'):
        kept(home, [notice(9001, affected('openssl', '3.0.13-0ubuntu3.2', []), published='2024-10-01T00:00:00Z')])
    assert un.status(folder=home / '.local/share/megalodon/ubuntu-notices')['edition']['newest'].startswith('2026-12-22')
    monkeypatch.setattr(un, '_now', lambda: datetime(2026, 12, 29, tzinfo=timezone.utc))
    assert ('MEDIUM', 'NOTICES_STALE', 'packages:ubuntu-notices') in rules(check(ubuntu, home))


def test_kernels_kept_to_fall_back_on_are_not_counted(ubuntu, home):
    def kernel(abi):
        return (f'\nPackage: linux-modules-{abi}-generic\nStatus: install ok installed\nArchitecture: amd64\n'
                f'Source: linux\nVersion: {abi}.{abi.rsplit("-", 1)[1]}\n')
    kept(home, [notice(9010, affected('linux', '6.8.0-47.47', [('CVE-2026-7001', 'high')]))])
    status = ubuntu / 'var/lib/dpkg/status'
    status.write_text(STATUS + kernel('6.8.0-44') + kernel('6.8.0-45'))
    assert check(ubuntu, home)['cves']['behind'][0]['packages'] == ['linux-modules-6.8.0-45-generic']
    status.write_text(STATUS + kernel('6.8.0-45') + kernel('6.8.0-47'))
    assert check(ubuntu, home)['cves']['behind'] == [], 'the fix is installed; booting it is another finding'


@pytest.mark.parametrize('low, high', [
    ('1.0~rc1-1', '1.0-1'), ('1.9', '1.10'), ('9.0', '1:1.0'), ('1.0-1ubuntu0.9', '1.0-1ubuntu0.10'),
    ('1.0a', '1.0+b'), ('1.0-1', '1.0-1ubuntu1'), ('2.16.01-1build1', '2.16.01-1ubuntu0.1~esm4'),
    ('1.0-1~', '1.0-1'), ('1.0-1ubuntu1', '1.0-1ubuntu1+esm1')])
def test_versions_sort_as_dpkg_sorts_them(low, high):
    assert un.version_key(low) < un.version_key(high)
    assert un.version_key('1.0-0') == un.version_key('1.0')


@pytest.mark.parametrize('raw, message', [
    (b'not an archive', 'not valid .xz'),
    (archive()[:-40], 'cut short'),
    (archive(end=False), 'cut short'),
    (lzma.compress(b'x' * 2048), 'not a tar file'),
    (archive([]), 'no Ubuntu security notices'),
    (archive([notice(1, affected('a1', '1', [], 'Ubuntu:22.04:LTS'))]), 'none of the 1 notices is for Ubuntu 24.04'),
    (archive([NOTICES[0], NOTICES[0]]), 'appears twice'),
    (archive([*NOTICES, notice(9009, dict(affected('a1', '1', []), ranges=[]))]), 'one fixed version'),
    (archive([*NOTICES, dict(notice(9009), affected=[dict(package=None)])]), 'OSV shape'),
    (archive(extra=[('osv/usn/USN-7-1.json', b'[' * 100_000)]), 'not UTF-8 JSON'),
])
def test_an_archive_that_cannot_be_read_whole_is_refused(tmp_path, raw, message):
    file = tmp_path / 'a.tar.xz'
    file.write_bytes(raw)
    with pytest.raises(un.NoticeError, match=message):
        un.import_path(file, folder=tmp_path / 'kept', release='24.04')
    assert not (tmp_path / 'kept' / un.FILE).exists()


def test_an_archive_past_its_limits_is_refused(tmp_path, monkeypatch):
    file = tmp_path / 'a.tar.xz'
    file.write_bytes(archive(extra=[('osv/cve/big.json', bytes(3 << 20))]))
    monkeypatch.setattr(un, 'MAX_UNPACKED', 2 << 20)
    with pytest.raises(un.NoticeError, match='past its size limit'):
        un.import_path(file, folder=tmp_path / 'kept', release='24.04')


def test_a_withdrawn_notice_and_a_repository_folder(tmp_path):
    folder = tmp_path / 'checkout/osv/usn'
    folder.mkdir(parents=True)
    for record in [*NOTICES[1:], dict(NOTICES[0], withdrawn='2026-12-22T00:00:00Z')]:
        (folder / f"{record['id']}.json").write_text(json.dumps(record))
    edition = un.import_path(tmp_path / 'checkout', folder=tmp_path / 'kept', release='24.04')['edition']
    assert (edition['read'], edition['notices']) == (5, 4)


def test_the_download_is_one_fixed_address_with_its_own_limits(tmp_path):
    asked = []
    un.update(folder=tmp_path, release='24.04', fetch=lambda url, limit: asked.append((url, limit)) or (archive(), None))
    assert asked == [('https://security-metadata.canonical.com/osv/osv-all.tar.xz', 256 * 1024 ** 2)]
    assert knowledge_sources.approved_url(un.URL)
    for url in (un.URL + '?x', un.URL.replace('osv-all', 'vex-all'), un.URL.replace('canonical', 'example')):
        assert not knowledge_sources.approved_url(url)
    with pytest.raises(ValueError, match='Unapproved'):
        knowledge_sources.fetch(knowledge_sources.EPSS_URL, 256 * 1024 ** 2)


def test_the_cli_keeps_and_describes_notices(tmp_path, monkeypatch, capsys):
    from megalodon.cli import main

    def run(*argv):
        with pytest.raises(SystemExit) as stop:
            main(['vulns', 'notices', *argv])
        return stop.value.code
    monkeypatch.setattr(un, 'DEFAULT_FOLDER', str(tmp_path / 'kept'))
    monkeypatch.setattr(un, 'host_release', lambda root='/': '24.04')
    assert not run('status') and json.loads(capsys.readouterr().out)['note'] == un.MISSING
    (tmp_path / 'a.tar.xz').write_bytes(archive())
    assert not run('import', str(tmp_path / 'a.tar.xz')) and '"notices": 5' in capsys.readouterr().out
    assert run('import', str(tmp_path / 'none')) == 2 and 'cannot be read' in capsys.readouterr().err
    monkeypatch.setattr(un, 'host_release', lambda root='/': None)
    assert run('import', str(tmp_path / 'a.tar.xz')) == 2 and 'not running it' in capsys.readouterr().err
