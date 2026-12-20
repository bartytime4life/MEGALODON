#!/usr/bin/env python3
"""Build megalodon/reference/attack-v1 from a pinned MITRE ATT&CK Enterprise STIX bundle.

The starter excerpt (security-v1) holds only the 48 ATT&CK records the shipped rules first needed. This table holds
every Enterprise technique and sub-technique ID with its name, tactics and status (active, deprecated or revoked),
so any technique a finding names can be checked and titled offline. No descriptions are kept.

    curl -sSo /tmp/ea.json https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/\
enterprise-attack/enterprise-attack-20.1.json
    curl -sSo /tmp/LICENSE.txt https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/LICENSE.txt
    python tools/build_attack_table.py /tmp/ea.json /tmp/LICENSE.txt

The bundle's SHA-256 must equal PINNED_SHA256 (the same edition the starter was cut from).
"""
from __future__ import annotations

import argparse
import bz2
import hashlib
import json
from pathlib import Path
import re
import sys

URL = ('https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/'
       'enterprise-attack-20.1.json')
LICENSE_URL = 'https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/LICENSE.txt'
PINNED_SHA256 = '539a843a7b53ed9749740b2123dddae3726b1a4831841c32aca740b011b910b5'
EDITION = '2026-11-05'
VERSION = '20.1'
OUT = Path(__file__).resolve().parents[1] / 'megalodon' / 'reference' / 'attack-v1'
TECHNIQUE = re.compile(r'T[0-9]{4}(?:\.[0-9]{3})?')


def build(bundle_raw: bytes, license_text: str) -> tuple[bytes, dict]:
    if hashlib.sha256(bundle_raw).hexdigest() != PINNED_SHA256:
        raise SystemExit('The ATT&CK bundle does not match the pinned SHA-256')
    bundle = json.loads(bundle_raw)
    techniques = {}
    for row in bundle['objects']:
        if row.get('type') != 'attack-pattern':
            continue
        ids = [r['external_id'] for r in row.get('external_references', ())
               if r.get('source_name') == 'mitre-attack' and TECHNIQUE.fullmatch(r.get('external_id', ''))]
        if len(ids) != 1:
            continue
        status = 'revoked' if row.get('revoked') else 'deprecated' if row.get('x_mitre_deprecated') else 'active'
        tactics = sorted({p['phase_name'] for p in row.get('kill_chain_phases', ())
                          if p.get('kill_chain_name') == 'mitre-attack'})
        entry = [row['name'], tactics, status]
        previous = techniques.get(ids[0])
        # One ID can appear on a revoked and an active object; the active one wins.
        if previous is None or previous[2] != 'active':
            techniques[ids[0]] = entry
    table = (json.dumps(dict(sorted(techniques.items())), sort_keys=True, separators=(',', ':'),
                        ensure_ascii=False) + '\n').encode()
    manifest = dict(
        schema='megalodon-attack-table-v1', name='MITRE ATT&CK Enterprise technique table', version=VERSION,
        edition=EDITION, url=URL, upstream_sha256=PINNED_SHA256, license='MITRE ATT&CK license',
        license_url=LICENSE_URL, license_text=license_text,
        attribution='© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission '
                    'of The MITRE Corporation.',
        coverage='Technique and sub-technique IDs, names, tactics and status only; no descriptions.',
        file='techniques.json', sha256=hashlib.sha256(table).hexdigest(), bytes=len(table),
        techniques=len(techniques),
        active=sum(1 for v in techniques.values() if v[2] == 'active'),
    )
    return table, manifest


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split('\n', 1)[0])
    parser.add_argument('bundle', type=Path)
    parser.add_argument('license', type=Path)
    parser.add_argument('--out', type=Path, default=OUT)
    args = parser.parse_args(argv)
    table, manifest = build(args.bundle.read_bytes(), args.license.read_text(encoding='utf-8'))
    if 'MITRE' not in manifest['license_text']:
        raise SystemExit('The license text does not look like MITRE\'s ATT&CK license')
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / 'techniques.json.bz2').write_bytes(bz2.compress(table, 9))
    (args.out / 'manifest.json').write_text(json.dumps(manifest, indent=2, sort_keys=True, ensure_ascii=False) + '\n',
                                            encoding='utf-8')
    print(f"{manifest['techniques']} techniques ({manifest['active']} active), {len(table)} bytes",
          file=sys.stderr)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
