"""Offline browser/editor extension baseline and check (megalodon extensions)."""
from __future__ import annotations

import json
import os

import pytest

from megalodon import extension_watch as ew

# A Chromium extension id is 32 letters a-p. These are valid ones built from parts.
ID_A = 'abcdefghijklmnop' * 2
ID_B = 'ponmlkjihgfedcba' * 2
ID_C = 'aphpaphpaphpaphp' * 2


def _chromium(home, profile, ext_id, version, manifest, *, family='google-chrome'):
    folder = home / f'.config/{family}/{profile}/Extensions/{ext_id}/{version}'
    folder.mkdir(parents=True, exist_ok=True)
    (folder / 'manifest.json').write_text(json.dumps(manifest))
    return folder


def _firefox(home, profile, addons):
    folder = home / f'.mozilla/firefox/{profile}'
    folder.mkdir(parents=True, exist_ok=True)
    (folder / 'extensions.json').write_text(json.dumps({'addons': addons}))


def _vscode(home, installed, *, family='.vscode'):
    folder = home / f'{family}/extensions'
    folder.mkdir(parents=True, exist_ok=True)
    (folder / 'extensions.json').write_text(json.dumps(installed))


def _rules(findings):
    return [f['rule_id'] for f in findings]


def test_baseline_then_no_change_has_no_findings(tmp_path):
    home = tmp_path / 'home'
    _chromium(home, 'Default', ID_A, '1.0', {'name': 'Tool', 'version': '1.0', 'permissions': ['storage']})
    manifest = tmp_path / 'base.json'
    ew.baseline(manifest, home=home)
    report = ew.check(manifest, home=home)
    assert report['findings'] == []
    assert report['severity_counts'] == {'LOW': 0, 'MEDIUM': 0, 'HIGH': 0, 'CRITICAL': 0}


def test_broad_browser_extension_added_is_medium(tmp_path):
    home = tmp_path / 'home'
    manifest = tmp_path / 'base.json'
    ew.baseline(manifest, home=home)
    _chromium(home, 'Default', ID_A, '1.0',
              {'name': 'Spy', 'version': '1.0', 'permissions': ['cookies'], 'host_permissions': ['<all_urls>']})
    report = ew.check(manifest, home=home)
    assert _rules(report['findings']) == ['BROWSER_EXTENSION_ADDED']
    item = report['findings'][0]
    assert item['severity'] == 'MEDIUM'
    assert item['technique'] == 'T1176'
    assert 'cookies' in item['detail']['broad_permissions']


def test_narrow_browser_extension_added_is_low(tmp_path):
    home = tmp_path / 'home'
    manifest = tmp_path / 'base.json'
    ew.baseline(manifest, home=home)
    _chromium(home, 'Default', ID_A, '1.0', {'name': 'Theme', 'version': '1.0', 'permissions': ['storage']})
    report = ew.check(manifest, home=home)
    assert _rules(report['findings']) == ['BROWSER_EXTENSION_ADDED']
    assert report['findings'][0]['severity'] == 'LOW'


def test_editor_extension_added_is_low(tmp_path):
    home = tmp_path / 'home'
    manifest = tmp_path / 'base.json'
    ew.baseline(manifest, home=home)
    _vscode(home, [{'identifier': {'id': 'ms-python.python'}, 'version': '2024.1',
                    'metadata': {'displayName': 'Python'}}])
    report = ew.check(manifest, home=home)
    assert _rules(report['findings']) == ['EDITOR_EXTENSION_ADDED']
    item = report['findings'][0]
    assert item['severity'] == 'LOW'
    assert item['technique'] == 'T1176.002'
    assert item['name'] == 'Python'


def test_permissions_grew_is_medium(tmp_path):
    home = tmp_path / 'home'
    _chromium(home, 'Default', ID_A, '1.0', {'name': 'Tool', 'version': '1.0', 'permissions': ['storage']})
    manifest = tmp_path / 'base.json'
    ew.baseline(manifest, home=home)
    # same id, new version folder, with an added broad permission
    _chromium(home, 'Default', ID_A, '1.1',
              {'name': 'Tool', 'version': '1.1', 'permissions': ['storage', 'webRequest']})
    report = ew.check(manifest, home=home)
    assert _rules(report['findings']) == ['EXTENSION_PERMISSIONS_GREW']
    item = report['findings'][0]
    assert item['severity'] == 'MEDIUM'
    assert item['detail']['permissions_added'] == ['webRequest']


def test_version_bump_without_new_permission_is_not_a_finding(tmp_path):
    """An ordinary auto-update: a new version folder, identical permissions, raises nothing."""
    home = tmp_path / 'home'
    _chromium(home, 'Default', ID_A, '1.0', {'name': 'Tool', 'version': '1.0', 'permissions': ['storage', 'tabs']})
    manifest = tmp_path / 'base.json'
    ew.baseline(manifest, home=home)
    _chromium(home, 'Default', ID_A, '2.0', {'name': 'Tool', 'version': '2.0', 'permissions': ['storage', 'tabs']})
    report = ew.check(manifest, home=home)
    assert report['findings'] == []


def test_ten_extensions_auto_updating_raise_nothing(tmp_path):
    home = tmp_path / 'home'
    ids = [chr(ord('a') + i) * 32 for i in range(10)]  # a*32, b*32, ... all within a-p
    for ext_id in ids:
        _chromium(home, 'Default', ext_id, '1.0', {'name': ext_id[0], 'version': '1.0', 'permissions': ['storage']})
    manifest = tmp_path / 'base.json'
    ew.baseline(manifest, home=home)
    for ext_id in ids:
        _chromium(home, 'Default', ext_id, '1.1', {'name': ext_id[0], 'version': '1.1', 'permissions': ['storage']})
    report = ew.check(manifest, home=home)
    assert not any(f['severity'] in ('MEDIUM', 'HIGH', 'CRITICAL') for f in report['findings'])


def test_extension_removed_is_low(tmp_path):
    home = tmp_path / 'home'
    _chromium(home, 'Default', ID_A, '1.0', {'name': 'Tool', 'version': '1.0', 'permissions': ['storage']})
    manifest = tmp_path / 'base.json'
    ew.baseline(manifest, home=home)
    # remove the extension entirely
    import shutil
    shutil.rmtree(home / '.config/google-chrome/Default/Extensions')
    report = ew.check(manifest, home=home)
    assert _rules(report['findings']) == ['EXTENSION_REMOVED']
    assert report['findings'][0]['severity'] == 'LOW'


def test_firefox_broad_origin_is_broad(tmp_path):
    home = tmp_path / 'home'
    manifest = tmp_path / 'base.json'
    ew.baseline(manifest, home=home)
    _firefox(home, 'abc.default', [{'id': 'x@y', 'version': '3.0', 'type': 'extension',
                                    'defaultLocale': {'name': 'FF Ext'},
                                    'userPermissions': {'permissions': [], 'origins': ['*://*/*']}}])
    report = ew.check(manifest, home=home)
    assert _rules(report['findings']) == ['BROWSER_EXTENSION_ADDED']
    assert report['findings'][0]['severity'] == 'MEDIUM'


def test_firefox_theme_is_ignored(tmp_path):
    home = tmp_path / 'home'
    manifest = tmp_path / 'base.json'
    ew.baseline(manifest, home=home)
    _firefox(home, 'abc.default', [{'id': 't@y', 'version': '1', 'type': 'theme'}])
    report = ew.check(manifest, home=home)
    assert report['findings'] == []


def test_localized_name_is_resolved_from_locales(tmp_path):
    home = tmp_path / 'home'
    manifest = tmp_path / 'base.json'
    ew.baseline(manifest, home=home)
    folder = _chromium(home, 'Default', ID_A, '1.0',
                       {'name': '__MSG_appName__', 'version': '1.0', 'permissions': ['storage']})
    locale = folder / '_locales/en'
    locale.mkdir(parents=True)
    (locale / 'messages.json').write_text(json.dumps({'appName': {'message': 'Real Name'}}))
    report = ew.check(manifest, home=home)
    assert report['findings'][0]['name'] == 'Real Name'


def test_extension_file_contents_never_leak(tmp_path):
    """Only ids/names/versions/permission names are recorded; the extension's own files are not read."""
    home = tmp_path / 'home'
    manifest = tmp_path / 'base.json'
    ew.baseline(manifest, home=home)
    folder = _chromium(home, 'Default', ID_A, '1.0',
                       {'name': 'Tool', 'version': '1.0', 'permissions': ['storage']})
    secret = 'SUPERSECRETTOKEN_abc123'
    (folder / 'background.js').write_text(f'const t = "{secret}";')
    (folder / 'storage.json').write_text(json.dumps({'cookie': secret}))
    report = ew.check(manifest, home=home)
    blob = json.dumps(report)
    assert secret not in blob


def test_malformed_manifest_becomes_a_gap_not_a_crash(tmp_path):
    home = tmp_path / 'home'
    folder = home / f'.config/google-chrome/Default/Extensions/{ID_A}/1.0'
    folder.mkdir(parents=True)
    (folder / 'manifest.json').write_text('{not valid json')
    report = ew.baseline(tmp_path / 'base.json', home=home)
    assert report['extensions'] == 0
    assert any('could not be read' in g for g in report['gaps'])


def test_baseline_refuses_to_overwrite_without_replace(tmp_path):
    home = tmp_path / 'home'
    manifest = tmp_path / 'base.json'
    ew.baseline(manifest, home=home)
    with pytest.raises(ew.ExtensionError):
        ew.baseline(manifest, home=home)
    # accept records the reviewed state over an existing baseline
    assert ew.accept(manifest, home=home)['action'] == 'accept'


def test_check_without_baseline_raises(tmp_path):
    with pytest.raises(ew.ExtensionError):
        ew.check(tmp_path / 'missing.json', home=tmp_path / 'home')


def test_baseline_must_be_private(tmp_path):
    home = tmp_path / 'home'
    manifest = tmp_path / 'base.json'
    ew.baseline(manifest, home=home)
    os.chmod(manifest, 0o644)
    with pytest.raises(ew.ExtensionError):
        ew.check(manifest, home=home)


def test_non_json_baseline_raises(tmp_path):
    manifest = tmp_path / 'base.json'
    manifest.write_text('not json at all')
    os.chmod(manifest, 0o600)
    with pytest.raises(ew.ExtensionError):
        ew.check(manifest, home=tmp_path / 'home')


def test_gaps_always_name_what_is_not_seen(tmp_path):
    report = ew.baseline(tmp_path / 'base.json', home=tmp_path / 'home')
    # The standing caveat is a structural scope statement, not a per-run coverage loss, so it is reported under
    # `coverage_scope`. Keeping it out of `gaps` lets a run that read everything it can read count as complete, so a
    # settled finding clears, while a run with an unreadable source stays incomplete and keeps an earlier finding open.
    assert any('managed or policy-installed' in s for s in report['coverage_scope'])
    assert not any('managed or policy-installed' in g for g in report['gaps'])


def test_cli_exit_codes(tmp_path, monkeypatch):
    """The real CLI path, with $HOME pointed at a synthetic home so snapshot() reads it."""
    from megalodon import cli
    home = tmp_path / 'home'
    home.mkdir()
    manifest = tmp_path / 'base.json'
    monkeypatch.setenv('HOME', str(home))

    def run(sub):
        args = cli.build_parser().parse_args(['extensions', sub, '--manifest', str(manifest)])
        return cli._extensions(args)

    assert run('baseline') == 0
    _chromium(home, 'Default', ID_A, '1.0',
              {'name': 'Spy', 'version': '1.0', 'permissions': ['debugger']})
    assert run('check') == 1   # a finding
    assert run('accept') == 0
    assert run('check') == 0   # accepted, nothing new


# --- Codex review regressions (PR #1794) -------------------------------------

def test_content_script_matches_widening_is_a_finding(tmp_path):
    # An extension that widens only a content-script match to <all_urls> has widened its access.
    home = tmp_path / 'home'
    manifest = tmp_path / 'base.json'
    _chromium(home, 'Default', ID_A, '1.0',
              {'name': 'CS', 'version': '1.0', 'content_scripts': [{'matches': ['https://one.example/*']}]})
    ew.baseline(manifest, home=home)
    _chromium(home, 'Default', ID_A, '1.1',
              {'name': 'CS', 'version': '1.1', 'content_scripts': [{'matches': ['<all_urls>']}]})
    report = ew.check(manifest, home=home)
    assert _rules(report['findings']) == ['EXTENSION_PERMISSIONS_GREW']
    assert '<all_urls>' in report['findings'][0]['detail']['permissions_added']


def test_content_script_all_urls_makes_a_new_extension_broad(tmp_path):
    home = tmp_path / 'home'
    manifest = tmp_path / 'base.json'
    ew.baseline(manifest, home=home)
    _chromium(home, 'Default', ID_A, '1.0',
              {'name': 'CS', 'version': '1.0', 'content_scripts': [{'matches': ['<all_urls>']}]})
    report = ew.check(manifest, home=home)
    assert _rules(report['findings']) == ['BROWSER_EXTENSION_ADDED']
    assert report['findings'][0]['severity'] == 'MEDIUM'


def test_chromium_install_suffix_does_not_break_version_order(tmp_path):
    # 1.0.10_0 is newer than 1.0.2_0; the _0 install serial must not drag it below.
    home = tmp_path / 'home'
    _chromium(home, 'Default', ID_A, '1.0.2_0', {'name': 'V', 'version': '1.0.2', 'permissions': ['storage']})
    _chromium(home, 'Default', ID_A, '1.0.10_0', {'name': 'V', 'version': '1.0.10', 'permissions': ['cookies']})
    state = ew.snapshot(home=home)
    entry = next(e for e in state['entries'].values() if e['id'] == ID_A)
    assert entry['version'] == '1.0.10_0'
    assert entry['broad'] is True            # cookies, only present in the newer version
    assert ew._version_key('1.0.10_0') > ew._version_key('1.0.2_0')


def test_unreadable_editor_inventory_is_a_gap_not_a_removal(tmp_path):
    home = tmp_path / 'home'
    manifest = tmp_path / 'base.json'
    _vscode(home, [{'identifier': {'id': 'vendor.tool'}, 'version': '1.0',
                    'metadata': {'displayName': 'Tool'}}])
    ew.baseline(manifest, home=home)
    # Corrupt the inventory in place: present, but no longer valid JSON.
    (home / '.vscode/extensions/extensions.json').write_text('{ this is not json')
    report = ew.check(manifest, home=home)
    assert 'EXTENSION_REMOVED' not in _rules(report['findings'])
    assert any('vscode' in g and 'not checked' in g for g in report['gaps'])


def test_unreadable_firefox_inventory_is_a_gap_not_a_removal(tmp_path):
    home = tmp_path / 'home'
    manifest = tmp_path / 'base.json'
    _firefox(home, 'p.default', [{'id': 'a@x', 'type': 'extension', 'version': '1.0',
                                  'defaultLocale': {'name': 'A'}}])
    ew.baseline(manifest, home=home)
    (home / '.mozilla/firefox/p.default/extensions.json').write_text('not json at all')
    report = ew.check(manifest, home=home)
    assert 'EXTENSION_REMOVED' not in _rules(report['findings'])
    assert any('firefox' in g and 'not checked' in g for g in report['gaps'])


def test_a_truly_removed_extension_is_still_reported(tmp_path):
    # The unreadable guard must not hide a genuine removal (inventory present and readable, extension gone).
    home = tmp_path / 'home'
    manifest = tmp_path / 'base.json'
    _vscode(home, [{'identifier': {'id': 'vendor.tool'}, 'version': '1.0', 'metadata': {'displayName': 'Tool'}}])
    ew.baseline(manifest, home=home)
    _vscode(home, [])                         # still a valid inventory, now empty
    report = ew.check(manifest, home=home)
    assert _rules(report['findings']) == ['EXTENSION_REMOVED']


def test_a_flagged_extension_is_not_silently_lost_when_its_source_becomes_unreadable(tmp_path):
    # Codex's scenario: an extension reported as added is still open, but on the next run its inventory cannot be
    # read, so `check` cannot re-emit the finding and instead names the coverage gap. The kept result must keep the
    # earlier finding open (carried), not let it vanish as if it had been resolved.
    from megalodon import results

    home = tmp_path / 'home'
    manifest = tmp_path / 'base.json'
    kept = tmp_path / 'results'
    ew.baseline(manifest, home=home)
    # A broad extension appears and is flagged on the first run.
    folder = _chromium(home, 'Default', ID_A, '1.0',
                       {'name': 'Spy', 'version': '1.0', 'permissions': ['cookies'],
                        'host_permissions': ['<all_urls>']})
    first = ew.check(manifest, home=home)
    assert 'BROWSER_EXTENSION_ADDED' in _rules(first['findings'])
    results.keep('extensions', first, 1, folder=kept)

    # Next run: that extension's manifest can no longer be read, so `check` cannot re-emit the finding and names a
    # gap instead. It is a coverage loss, not a removal.
    (folder / 'manifest.json').write_text('{ not json')
    second = ew.check(manifest, home=home)
    assert 'BROWSER_EXTENSION_ADDED' not in _rules(second['findings'])
    assert any('could not be read' in g and 'not checked' in g for g in second['gaps'])
    # An unreadable source is a per-run coverage loss, so this run is not complete and the finding cannot settle.
    assert results.complete(second, 1) is False

    record = results.keep('extensions', second, 1, folder=kept)
    assert record
    saved = results.last('extensions', folder=kept)
    carried = saved.get('carried') or {}
    carried_rules = [e['finding'].get('rule_id') for e in carried.get('findings', [])]
    assert 'BROWSER_EXTENSION_ADDED' in carried_rules, 'the flagged extension must stay open, not vanish silently'


def test_oversize_baseline_is_refused_and_the_old_one_is_kept(tmp_path, monkeypatch):
    path = tmp_path / 'base.json'
    ew._write(path, {'schema': ew.SCHEMA, 'entries': {'browser:chrome:Default:x': {'id': 'x'}}})
    good = path.read_bytes()
    monkeypatch.setattr(ew, 'MAX_BASELINE_BYTES', 50)
    with pytest.raises(ew.ExtensionError):
        ew._write(path, {'schema': ew.SCHEMA, 'entries': {str(i): {'id': 'x' * 100} for i in range(100)}})
    assert path.read_bytes() == good          # the previous usable baseline survived
