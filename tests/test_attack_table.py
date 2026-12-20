"""The full ATT&CK technique table: it matches its manifest, and every technique the code or docs name exists."""
import bz2
import hashlib
import json
from pathlib import Path
import re

import pytest

from megalodon import attack_table, cli, dashboard_defense_matrix

ROOT = Path(__file__).resolve().parents[1]
ID = re.compile(r"(?<![A-Za-z.])(T[0-9]{4}(?:\.[0-9]{3})?)\b")


def test_the_table_matches_its_manifest_and_release():
    manifest, table = attack_table.load()
    assert manifest['version'] == '20.1' and manifest['techniques'] == len(table) > 800
    assert manifest['upstream_sha256'] == '539a843a7b53ed9749740b2123dddae3726b1a4831841c32aca740b011b910b5'
    # The starter excerpt was cut from the same bundle.
    starter = json.loads((ROOT / 'megalodon/reference/security-v1/starter.json').read_text())
    assert starter['sources']['attack']['sha256'] == manifest['upstream_sha256']
    assert 'The MITRE Corporation' in manifest['license_text'] and 'MITRE' in manifest['attribution']
    raw = bz2.decompress((ROOT / 'megalodon/reference/attack-v1/techniques.json.bz2').read_bytes())
    assert hashlib.sha256(raw).hexdigest() == manifest['sha256'] and len(raw) == manifest['bytes']
    for entry in starter['entries']:
        if entry['source'] == 'attack' and entry['identifier'].startswith('T'):
            assert table[entry['identifier']][0] == entry['title'], entry['identifier']


def test_lookup_names_tactics_status_and_links():
    assert attack_table.lookup('t1505.003') == dict(
        id='T1505.003', name='Web Shell', tactics=['persistence'], status='active',
        url='https://attack.mitre.org/techniques/T1505/003/')
    assert attack_table.title('T1190') == 'Exploit Public-Facing Application'
    for bad in ('T9999', 'T1190.1', 'AML.T0051', '', None, 'T1190; DROP'):
        assert attack_table.lookup(bad) is None


def _ids(paths):
    for path in paths:
        for match in ID.finditer(path.read_text(encoding='utf-8')):
            yield match.group(1), path.relative_to(ROOT)


def test_every_technique_the_code_and_docs_name_exists_and_is_active():
    paths = [*ROOT.joinpath('megalodon').rglob('*.py'), *ROOT.joinpath('docs').rglob('*.md'), ROOT / 'README.md']
    bad = sorted({(code, str(where)) for code, where in _ids(paths)
                  if (attack_table.lookup(code) or {}).get('status') != 'active'})
    assert bad == []


def test_the_matrix_names_techniques_the_starter_has_no_text_for():
    assert dashboard_defense_matrix._full_title('T1190') == (
        'Exploit Public-Facing Application (name only; no starter text)')
    assert dashboard_defense_matrix._full_title('T9999') == 'Absent from starter'


@pytest.mark.parametrize('ids, code', [(['T1190', 'T1046'], 0), (['T1190', 'T9999'], 1)])
def test_the_lookup_command(ids, code, capsys):
    with pytest.raises(SystemExit) as exit_:
        cli.main(['attack', 'lookup', *ids])
    assert exit_.value.code == code
    result = json.loads(capsys.readouterr().out)
    assert result['release'] == '20.1' and [t['id'] for t in result['techniques']] == [
        i for i in ids if i != 'T9999']


def test_the_release_sbom_accounts_for_the_table():
    import sys
    sys.path.insert(0, str(ROOT / 'tools'))
    import release_evidence_packet as rep

    folder = 'megalodon/reference/attack-v1/'
    members = {folder + name: (ROOT / folder / name).read_bytes() for name in ('manifest.json',
                                                                               'techniques.json.bz2')}
    claimed = set()
    component = rep._attack_table(members, claimed)
    assert claimed == set(members) and component['bom-ref'] == 'bundled:attack-v1'
    assert component['licenses'] == [{'license': {'name': 'MITRE ATT&CK license'}}]
    members[folder + 'techniques.json.bz2'] = bz2.compress(b'{}\n')
    with pytest.raises(rep.PacketError):
        rep._attack_table(members, set())
