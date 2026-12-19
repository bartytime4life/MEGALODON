"""CVE Program records: strict summaries, closed fetch addresses, change-log refresh, HUD desk."""
from __future__ import annotations

import json
import time

import pytest

from megalodon import cve_records, knowledge_sources
from megalodon.cve_records import CveError, summarize


def record(cve='CVE-2024-3400', **extra):
    data = {
        'dataType': 'CVE_RECORD', 'dataVersion': '5.1',
        'cveMetadata': {'cveId': cve, 'state': 'PUBLISHED', 'assignerShortName': 'palo_alto',
                        'datePublished': '2024-04-12T07:20:00.707Z', 'dateUpdated': '2025-10-21T23:05:21.315Z'},
        'containers': {
            'cna': {
                'title': 'PAN-OS command injection',
                'descriptions': [{'lang': 'es', 'value': 'otro'}, {'lang': 'en', 'value': 'A  command\x07 injection'}],
                'problemTypes': [{'descriptions': [{'cweId': 'CWE-77', 'lang': 'en', 'description': 'CWE-77 x'}]}],
                'metrics': [{'cvssV3_1': {'baseScore': 10, 'baseSeverity': 'CRITICAL',
                                          'vectorString': 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H'}},
                            {'cvssV4_0': {'baseScore': 11, 'baseSeverity': 'CRITICAL'}},
                            {'cvssV3_0': {'baseScore': 9.8, 'baseSeverity': '<b>', 'vectorString': '<script>'}}],
                'affected': [{'vendor': 'Palo Alto Networks', 'product': 'PAN-OS', 'defaultStatus': 'unaffected',
                              'versions': [{'version': '11.1.0', 'lessThan': '11.1.2-h3', 'status': 'affected',
                                            'versionType': 'custom'}] * 20}] * 20,
            },
            'adp': [
                {'providerMetadata': {'shortName': 'someone-else'},
                 'metrics': [{'other': {'type': 'ssvc', 'content': {'options': [{'Exploitation': 'none'}]}}}]},
                {'providerMetadata': {'shortName': 'CISA-ADP'},
                 'metrics': [{'other': {'type': 'ssvc', 'content': {
                     'timestamp': '2024-04-17T04:00:13.543Z', 'version': '2.0.3',
                     'options': [{'Exploitation': 'active'}, {'Automatable': 'yes'}, {'Technical Impact': 'total'},
                                 {'Exploitation': 'weird'}, {'Other': 'x'}]}}},
                             {'other': {'type': 'kev', 'content': {'dateAdded': '2024-04-12'}}}],
                 'problemTypes': [{'descriptions': [{'cweId': 'CWE-20'}]}]},
            ],
        },
    }
    data.update(extra)
    return json.dumps(data).encode()


def test_a_record_becomes_a_fixed_field_summary():
    s = summarize('CVE-2024-3400', record())
    assert s['state'] == 'PUBLISHED' and s['data_version'] == '5.1'
    assert s['description'] == 'A command injection'           # English, printable, spaces folded
    assert s['cwe'] == ['CWE-77', 'CWE-20']
    assert s['ssvc'] == dict(exploitation='active', automatable='yes', technical_impact='total',
                             timestamp='2024-04-17T04:00:13.543Z', version='2.0.3')
    assert s['kev_date_added'] == '2024-04-12'
    assert [(c['version'], c['score'], c['severity'], c['vector']) for c in s['cvss']] == [
        ('3.1', 10.0, 'CRITICAL', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H'), ('3.0', 9.8, None, None)]
    assert len(s['affected']) == cve_records.MAX_PRODUCTS and s['affected_more'] == 4
    assert len(s['affected'][0]['versions']) == cve_records.MAX_VERSIONS


@pytest.mark.parametrize('raw', [
    b'', b'[]', b'{"dataType":"CVE_RECORD"}', record(dataVersion='4.0'), record(dataType='OTHER'),
    record('CVE-2024-3401'), b'{' * 40 + b'}' * 40, b'\xff\xfe', b'x' * (cve_records.MAX_RECORD_BYTES + 1),
])
def test_records_that_are_not_cve_json_5_for_this_id_are_refused(raw):
    with pytest.raises(CveError):
        summarize('CVE-2024-3400', raw)


def test_a_rejected_record_keeps_its_reason():
    raw = json.dumps({'dataType': 'CVE_RECORD', 'dataVersion': '5.0',
                      'cveMetadata': {'cveId': 'CVE-2024-0001', 'state': 'REJECTED'},
                      'containers': {'cna': {'rejectedReasons': [{'lang': 'en', 'value': 'Duplicate.'}]}}}).encode()
    assert summarize('CVE-2024-0001', raw)['description'] == 'Duplicate.'


def test_only_the_exact_record_address_for_an_id_is_approved():
    assert cve_records.record_url('CVE-2024-3400').endswith('/cves/2024/3xxx/CVE-2024-3400.json')
    assert cve_records.record_url('CVE-2026-127059').endswith('/cves/2026/127xxx/CVE-2026-127059.json')
    assert knowledge_sources.approved_url(cve_records.record_url('CVE-2024-0001'))
    base = knowledge_sources.RAW + 'CVEProject/cvelistV5/main/cves/'
    for path in ('2024/4xxx/CVE-2024-3400.json', '2023/3xxx/CVE-2024-3400.json', '2024/03xxx/CVE-2024-3400.json',
                 '2024/3xxx/CVE-2024-3400.json?x', '2024/3xxx/../../README.md'):
        assert not knowledge_sources.approved_url(base + path), path
    for bad in ('CVE-24-1', 'cve-2024-3400', 'CVE-1899-0001', 'CVE-2024-3400 '):
        with pytest.raises(CveError):
            cve_records.record_url(bad)


def fetcher(store, calls):
    def fetch(url, limit, stop=None):
        calls.append(url)
        if url not in store:
            raise ValueError('Public source is unavailable')
        return store[url], None
    return fetch


def test_lookup_fetches_once_keeps_privately_and_reads_offline(tmp_path):
    store = {cve_records.record_url('CVE-2024-3400'): record()}
    calls = []
    folder = tmp_path / 'cve'
    result = cve_records.lookup(['CVE-2024-3400', 'CVE-2024-3401'], folder=folder, fetch=fetcher(store, calls))
    assert [r['cve'] for r in result['records']] == ['CVE-2024-3400']
    assert list(result['failed']) == ['CVE-2024-3401'] and len(calls) == 2
    kept = folder / 'records' / 'CVE-2024-3400.json'
    assert kept.stat().st_mode & 0o777 == 0o600 and folder.stat().st_mode & 0o777 == 0o700
    again = cve_records.lookup(['CVE-2024-3400'], folder=folder, fetch=fetcher({}, calls))
    assert again['records'][0]['ssvc']['exploitation'] == 'active' and len(calls) == 2
    offline = cve_records.lookup(['CVE-2024-3400', 'CVE-2024-3401'], folder=folder, offline=True,
                                 fetch=lambda *a: pytest.fail('offline lookup fetched'))
    assert offline['missing'] == ['CVE-2024-3401'] and offline['gaps']
    # A kept file that another user could read, or that names another CVE, is not trusted.
    kept.chmod(0o644)
    assert cve_records.kept(['CVE-2024-3400'], folder=folder) == ([], ['CVE-2024-3400'])
    kept.chmod(0o600)
    folder.chmod(0o755)
    with pytest.raises(CveError):
        cve_records.lookup(['CVE-2024-3400'], folder=folder, offline=True)


def test_lookup_caps_ids_and_downloads(tmp_path, monkeypatch):
    with pytest.raises(CveError):
        cve_records.lookup([], folder=tmp_path / 'c', offline=True)
    with pytest.raises(CveError):
        cve_records.lookup([f'CVE-2024-{1000 + i}' for i in range(cve_records.MAX_LOOKUP + 1)], folder=tmp_path / 'c')
    monkeypatch.setattr(cve_records, 'MAX_FETCH', 2)
    calls = []
    result = cve_records.lookup([f'CVE-2024-{1000 + i}' for i in range(5)], folder=tmp_path / 'c',
                                fetch=fetcher({}, calls))
    assert len(calls) == 2 and len(result['missing']) == 3 and 'at most 2' in result['gaps'][0]


def test_refresh_refetches_only_kept_records_the_change_log_lists_as_newer(tmp_path):
    folder = tmp_path / 'cve'
    old = record()
    store = {cve_records.record_url('CVE-2024-3400'): old, cve_records.record_url('CVE-2024-0001'): record('CVE-2024-0001')}
    cve_records.lookup(['CVE-2024-3400', 'CVE-2024-0001'], folder=folder, fetch=fetcher(store, []))
    log = [{'fetchTime': '2026-11-17T18:00:00.000Z', 'new': [],
            'updated': [{'cveId': 'CVE-2024-3400', 'dateUpdated': '2026-12-17T10:00:00.000Z'},
                        {'cveId': 'CVE-2024-0001', 'dateUpdated': '2020-01-01T00:00:00.000Z'},
                        {'cveId': 'CVE-2099-0001', 'dateUpdated': '2026-12-17T10:00:00.000Z'}, 'junk']}, 'junk']
    store[knowledge_sources.CVE_DELTA_URL] = json.dumps(log).encode()
    calls = []
    result = cve_records.refresh(folder=folder, fetch=fetcher(store, calls))
    assert result['changed'] == ['CVE-2024-3400'] and result['refreshed'] == ['CVE-2024-3400']
    assert calls == [knowledge_sources.CVE_DELTA_URL, cve_records.record_url('CVE-2024-3400')]
    assert result['kept'] == 2 and not result['failed']
    store[knowledge_sources.CVE_DELTA_URL] = b'{"not": "a list"}'
    with pytest.raises(CveError):
        cve_records.refresh(folder=folder, fetch=fetcher(store, []))
    empty = cve_records.refresh(folder=tmp_path / 'none', fetch=lambda *a: pytest.fail('nothing kept, nothing fetched'))
    assert empty['kept'] == 0


def test_cves_in_reads_ids_from_a_saved_notice(tmp_path):
    path = tmp_path / 'usn.json'
    path.write_text(json.dumps({'cves': ['CVE-2026-0001', 'CVE-2026-0001'], 'x': 'see CVE-2024-3400.'}))
    assert cve_records.cves_in(path) == ['CVE-2026-0001', 'CVE-2024-3400']


def test_the_hud_desk_reads_without_downloading_and_runs_one_fetch(tmp_path):
    store = {cve_records.record_url('CVE-2024-3400'): record()}
    calls = []
    desk = cve_records.Desk(folder=tmp_path / 'cve', fetch=fetcher(store, calls))
    assert desk.read(['CVE-2024-3400'])['missing'] == ['CVE-2024-3400'] and calls == []
    assert desk.start(['CVE-2024-3400']) == dict(busy=True, accepted=True)
    for _ in range(200):
        if not desk.busy:
            break
        time.sleep(0.01)
    answer = desk.read(['CVE-2024-3400'])
    assert [r['cve'] for r in answer['records']] == ['CVE-2024-3400'] and answer['last']['fetched'] == 1


def test_the_knowledge_action_accepts_only_a_closed_fetch(tmp_path, monkeypatch):
    from megalodon import execution_boundary
    from megalodon.knowledge import KnowledgeLibrary
    monkeypatch.setattr(execution_boundary, 'require_effects_allowed', lambda: None)
    library = KnowledgeLibrary(tmp_path, downloader=fetcher({}, []))
    for body in ({'action': 'cve-fetch'}, {'action': 'cve-fetch', 'ids': 'CVE-2024-3400'},
                 {'action': 'cve-fetch', 'ids': ['CVE-2024-3400', 'CVE-2024-3400']},
                 {'action': 'cve-fetch', 'ids': ['../x']}, {'action': 'cve-fetch', 'ids': [], 'x': 1},
                 {'action': 'cve-fetch', 'ids': [f'CVE-2024-{1000 + i}' for i in range(51)]}):
        with pytest.raises(ValueError):
            library.action(body)
    assert library.action({'action': 'cve-fetch', 'ids': ['CVE-2024-3400']}) == dict(busy=True, accepted=True)
    assert library.cve.folder == tmp_path / '.local/share/megalodon/cve'


def test_closing_the_desk_stops_before_the_next_download_and_joins(tmp_path):
    import threading
    gate, entered, calls = threading.Event(), threading.Event(), []
    store = {cve_records.record_url(c): record(c) for c in ('CVE-2024-3400', 'CVE-2024-3401')}

    def slow(url, limit, stop=None):
        calls.append(url)
        entered.set()
        assert gate.wait(5)
        return store[url], None
    desk = cve_records.Desk(folder=tmp_path / 'cve', fetch=slow)
    assert desk.start(['CVE-2024-3400', 'CVE-2024-3401']) == dict(busy=True, accepted=True)
    assert entered.wait(5)
    closer = threading.Thread(target=desk.close)
    closer.start()
    gate.set()
    closer.join(5)
    assert not closer.is_alive() and not desk.busy and len(calls) == 1
    assert desk.start(['CVE-2024-3401']) == dict(busy=False, accepted=False) and len(calls) == 1


def test_cli_lookup_exits_1_when_a_requested_record_is_not_read(tmp_path, monkeypatch, capsys):
    from megalodon.cli import main
    monkeypatch.setenv('HOME', str(tmp_path))
    monkeypatch.setenv('XDG_DATA_HOME', str(tmp_path / 'data'))
    with pytest.raises(SystemExit) as stopped:
        main(['cve', 'lookup', '--offline', 'CVE-2024-3400'])
    assert stopped.value.code == 1
    assert json.loads(capsys.readouterr().out)['missing'] == ['CVE-2024-3400']


def test_the_desk_forwards_its_stop_to_the_download_in_flight(tmp_path):
    import threading
    seen, entered = [], threading.Event()

    def cancellable(url, limit, stop=None):
        seen.append(stop)
        entered.set()
        assert stop is not None and stop.wait(5)   # the real fetch kills its worker when this is set
        raise ValueError('Download cancelled')
    desk = cve_records.Desk(folder=tmp_path / 'cve', fetch=cancellable)
    assert desk.start(['CVE-2024-3400'])['accepted'] is True
    assert entered.wait(5)
    desk.close(timeout=5)
    assert seen == [desk.stop] and not desk.busy and desk.last['fetched'] == 0
    assert not list((tmp_path / 'cve').rglob('CVE-*.json'))


def test_a_download_that_ends_after_close_is_not_kept(tmp_path):
    stop = threading_event()
    store = {cve_records.record_url('CVE-2024-3400'): record()}

    def late(url, limit, stop=None):
        stop.set()                                 # the HUD closed while the bytes were arriving
        return store[url], None
    result = cve_records.lookup(['CVE-2024-3400'], folder=tmp_path / 'cve', fetch=late, stop=stop)
    assert result['records'] == [] and 'cancelled' in result['failed']['CVE-2024-3400']
    assert not list((tmp_path / 'cve').rglob('CVE-*.json'))


def threading_event():
    import threading
    return threading.Event()


def test_supplier_adp_containers_become_a_fixed_field_product_status():
    data = json.loads(record())
    data['containers']['adp'] += [
        {'x_adpType': 'supplier', 'providerMetadata': {'shortName': 'redhat-SADP', 'dateUpdated': '2026-07-15T01:28:05Z'},
         'affected': [{'vendor': 'Red Hat', 'product': 'Red Hat Enterprise Linux 9', 'packageName': 'demo',
                       'defaultStatus': 'unaffected'}],
         'metrics': [{'other': {'type': 'Red Hat severity rating', 'content': {'value': 'Important'}}}],
         'references': [{'url': 'https://security.access.redhat.com/data/csaf/v2/vex/2024/cve-2024-3400.json',
                         'tags': ['x_sadp-csaf-vex']},
                        {'url': 'javascript:alert(1)', 'tags': ['x_sadp-csaf-vex']},
                        {'url': 'https://bugzilla.example/1', 'tags': ['issue-tracking']}]},
        {'providerMetadata': {'shortName': 'siemens-SADP', 'x_adpType': 'supplier'},
         'affected': [{'vendor': 'Siemens', 'product': 'SIMATIC', 'defaultStatus': 'unknown',
                       'versions': [{'version': '0', 'lessThan': 'V3.1', 'status': 'affected'},
                                    {'version': 'V3.1', 'status': 'unaffected'}]}]},
        {'x_adpType': 'supplier', 'providerMetadata': {'shortName': 'acme-SADP'}, 'affected': 'not a list'},
    ]
    summary = summarize('CVE-2024-3400', json.dumps(data).encode())
    assert [(s['supplier'], s['status']) for s in summary['suppliers']] == [
        ('redhat', 'not affected'), ('siemens', 'mixed'), ('acme', 'unknown')]
    red = summary['suppliers'][0]
    assert red['severity'] == 'Important' and red['products'][0]['package'] == 'demo'
    assert red['vex'] == ['https://security.access.redhat.com/data/csaf/v2/vex/2024/cve-2024-3400.json']
    assert red['updated'] == '2026-07-15T01:28:05Z'
    # Supplier containers never feed CISA's SSVC, scores or weaknesses.
    assert summary['ssvc']['exploitation'] == 'active' and all(c['source'] != 'redhat-SADP' for c in summary['cvss'])
    data['containers']['adp'] = [dict(data['containers']['adp'][2], providerMetadata={'shortName': f'v{i}-SADP'})
                                 for i in range(20)]
    assert len(summarize('CVE-2024-3400', json.dumps(data).encode())['suppliers']) == cve_records.MAX_SUPPLIERS


def _long(n):
    return 'x' * n


def test_a_supplier_verdict_counts_products_and_versions_past_the_shown_limits():
    def supplier(affected):
        data = json.loads(record())
        data['containers']['adp'] = [{'x_adpType': 'supplier', 'providerMetadata': {'shortName': 'demo-SADP'},
                                      'affected': affected}]
        return summarize('CVE-2024-3400', json.dumps(data).encode())['suppliers'][0]
    many = [{'product': f'p{n}', 'defaultStatus': 'unaffected'} for n in range(20)] + \
           [{'product': 'last', 'defaultStatus': 'affected'}]
    shown = supplier(many)
    assert shown['status'] == 'mixed' and len(shown['products']) == cve_records.MAX_SUPPLIER_PRODUCTS
    assert shown['products_more'] == len(many) - cve_records.MAX_SUPPLIER_PRODUCTS
    versions = [{'version': str(n), 'status': 'unaffected'} for n in range(20)] + [{'version': '99', 'status': 'affected'}]
    assert supplier([{'product': 'p', 'versions': versions}])['status'] == 'mixed'
    malformed = [{'product': 'p', 'defaultStatus': ['affected'], 'versions': [{'version': '1', 'status': {'x': 1}}]},
                 {'product': 'q', 'defaultStatus': 'unaffected'}]
    assert supplier(malformed)['status'] == 'not affected'


def test_the_largest_possible_summary_is_still_read_back(tmp_path):
    version = {'version': _long(500), 'lessThan': _long(500), 'lessThanOrEqual': _long(500),
               'versionType': _long(500), 'status': 'affected'}
    product = {'vendor': _long(500), 'product': _long(500), 'packageName': _long(500), 'defaultStatus': 'affected',
               'versions': [version] * 13}
    data = json.loads(record())
    data['containers']['cna'].update(title=_long(2000), descriptions=[{'lang': 'en', 'value': _long(20000)}],
                                     affected=[product] * 17,
                                     problemTypes=[{'descriptions': [{'cweId': f'CWE-{n}'} for n in range(500)]}])
    data['containers']['adp'] = [{'x_adpType': 'supplier', 'providerMetadata': {'shortName': _long(500) + '-SADP',
                                                                                 'dateUpdated': '2026-12-19T00:00:00Z'},
                                  'affected': [product] * 5,
                                  'metrics': [{'other': {'type': 'severity', 'content': {'value': _long(500)}}}],
                                  'references': [{'url': 'https://v.example/' + _long(390), 'tags': ['x_sadp-vex']}] * 9}
                                 ] * 9
    store = {cve_records.record_url('CVE-2024-3400'): json.dumps(data).encode()}
    folder = tmp_path / 'cve'
    first = cve_records.lookup(['CVE-2024-3400'], folder=folder, fetch=fetcher(store, []))
    assert first['failed'] == {} and len(first['records'][0]['suppliers']) == cve_records.MAX_SUPPLIERS
    assert (folder / 'records' / 'CVE-2024-3400.json').stat().st_size <= cve_records.MAX_KEPT_BYTES
    again = cve_records.lookup(['CVE-2024-3400'], folder=folder, offline=True)
    assert again['missing'] == [] and again['records'][0]['cve'] == 'CVE-2024-3400'
