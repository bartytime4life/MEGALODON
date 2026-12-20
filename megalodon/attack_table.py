"""Every MITRE ATT&CK Enterprise technique ID with its name, tactics and status, offline.

The bundled starter (``reference/security-v1``) carries text for the 48 ATT&CK
records the first rules needed. Findings from host checks name other
techniques too: T1190 for a crashing web worker, T1505.003 for a web shell.
``reference/attack-v1`` holds the whole Enterprise technique list from the
same pinned ATT&CK release (20.1), names and tactics only, built by
``tools/build_attack_table.py``. `megalodon attack lookup T1190 ...` reads it,
the Defense Matrix titles techniques the starter leaves out from it, and a
test checks every technique ID the code names exists and is not revoked or
deprecated.

ATT&CK® is © The MITRE Corporation, reproduced under its license; the license
text travels in the bundle's manifest.
"""
from __future__ import annotations

import bz2
from functools import lru_cache
from hashlib import sha256
from importlib import resources
import json
import re

TECHNIQUE = re.compile(r'T[0-9]{4}(?:\.[0-9]{3})?')
MAX_TABLE_BYTES = 1024 * 1024
STATUSES = ('active', 'deprecated', 'revoked')


class AttackTableError(ValueError):
    pass


@lru_cache(maxsize=1)
def load() -> tuple[dict, dict]:
    """(manifest, {technique ID: (name, tactics, status)}); refuses a table whose bytes do not match."""
    root = resources.files('megalodon.reference').joinpath('attack-v1')
    try:
        manifest = json.loads(root.joinpath('manifest.json').read_text(encoding='utf-8'))
        raw = bz2.decompress(root.joinpath('techniques.json.bz2').read_bytes())
    except (OSError, ValueError, EOFError) as error:
        raise AttackTableError('The bundled ATT&CK table could not be read') from error
    if (manifest.get('schema') != 'megalodon-attack-table-v1' or len(raw) > MAX_TABLE_BYTES
            or len(raw) != manifest.get('bytes') or sha256(raw).hexdigest() != manifest.get('sha256')):
        raise AttackTableError('The bundled ATT&CK table does not match its manifest')
    table = {}
    for code, row in json.loads(raw).items():
        if (not TECHNIQUE.fullmatch(code) or not isinstance(row, list) or len(row) != 3
                or not isinstance(row[0], str) or not isinstance(row[1], list) or row[2] not in STATUSES):
            raise AttackTableError('The bundled ATT&CK table is malformed')
        table[code] = (row[0], tuple(row[1]), row[2])
    return manifest, table


def lookup(code: str) -> dict | None:
    """{id, name, tactics, status, url} for one technique ID, or None when ATT&CK has no such ID."""
    if not isinstance(code, str) or not TECHNIQUE.fullmatch(code.strip().upper()):
        return None
    code = code.strip().upper()
    row = load()[1].get(code)
    if row is None:
        return None
    path = code.replace('.', '/')
    return dict(id=code, name=row[0], tactics=list(row[1]), status=row[2],
                url=f'https://attack.mitre.org/techniques/{path}/')


def title(code: str) -> str | None:
    found = lookup(code)
    return None if found is None else found['name']


def report(codes) -> dict:
    """The CLI answer for a list of IDs: found ones, unknown ones, and the release they come from."""
    manifest, _table = load()
    found, unknown = [], []
    for code in codes:
        entry = lookup(code)
        (found if entry is not None else unknown).append(entry if entry is not None else str(code)[:32])
    return dict(schema='megalodon-attack-lookup-v1', release=manifest['version'], edition=manifest['edition'],
                techniques=found, unknown=unknown, attribution=manifest['attribution'])
