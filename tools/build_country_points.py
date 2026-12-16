"""Regenerate megalodon/country_points.py from a pinned Natural Earth file.

Natural Earth is public domain. Only the ISO 3166-1 alpha-2 code, the short
name and the publisher's label point are kept, rounded to 0.1 degree.

    python tools/build_country_points.py [--source PATH]
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import urllib.request

COMMIT = 'ca96624a56bd078437bca8184e78163e5039ad19'
URL = ('https://raw.githubusercontent.com/nvkelso/natural-earth-vector/'
       f'{COMMIT}/geojson/ne_50m_admin_0_countries.geojson')
SHA256 = '3e458fc036ad0a66411f2c1e6cac49c5d7bfb81cb1123bc513b22511a2b7fdeb'
OUTPUT = Path(__file__).resolve().parents[1] / 'megalodon' / 'country_points.py'


def points(raw: bytes) -> dict[str, tuple[str, float, float]]:
    if hashlib.sha256(raw).hexdigest() != SHA256:
        raise SystemExit('Natural Earth source does not match the pinned SHA-256')
    result = {}
    for feature in json.loads(raw)['features']:
        p = feature['properties']
        code = p['ISO_A2'] if re.fullmatch('[A-Z]{2}', p['ISO_A2']) else p['ISO_A2_EH']
        if not re.fullmatch('[A-Z]{2}', code) or code in result:
            continue
        name = ' '.join(str(p['NAME']).split())
        result[code] = (name, round(float(p['LABEL_X']), 1), round(float(p['LABEL_Y']), 1))
    return dict(sorted(result.items()))


def render(table: dict[str, tuple[str, float, float]]) -> str:
    rows = ''.join(f'    {code!r}: ({name!r}, {x!r}, {y!r}),\n' for code, (name, x, y) in table.items())
    return (
        '"""Country label points for the INTEL incident atlas. Generated; do not edit.\n\n'
        'Regenerate with tools/build_country_points.py. Natural Earth is public domain.\n"""\n\n'
        f'SOURCE = {{\n    {"name"!r}: {"Natural Earth 1:50m admin-0 countries 4.0.0"!r},\n'
        f'    {"url"!r}: {URL!r},\n    {"sha256"!r}: {SHA256!r},\n'
        f'    {"license"!r}: {"Public domain"!r},\n'
        f'    {"derivation"!r}: {"ISO_A2 (ISO_A2_EH when unassigned), NAME, LABEL_X/LABEL_Y rounded to 0.1 degree"!r},\n}}\n\n'
        f'# code: (name, longitude, latitude)\nPOINTS = {{\n{rows}}}\n'
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--source', type=Path, help='a local copy of the pinned file')
    args = parser.parse_args()
    if args.source:
        raw = args.source.read_bytes()
    else:
        with urllib.request.urlopen(URL, timeout=60) as response:
            raw = response.read(8 * 1024 * 1024)
    OUTPUT.write_text(render(points(raw)), encoding='utf-8')
    print(f'wrote {OUTPUT}')


if __name__ == '__main__':
    main()
