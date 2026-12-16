"""Regenerate the incident atlas's country data from pinned Natural Earth files.

Natural Earth is public domain. megalodon/country_points.py keeps only the ISO
3166-1 alpha-2 code, the short name and the publisher's label point, rounded to
0.1 degree. With --shapes, the 1:110m admin-0 polygons are written unchanged
apart from a one-field `c` (the same ISO code) to
megalodon/assets/address-map/country-shapes.geojson.gz, and the map manifest
records its source and hashes.

    python tools/build_country_points.py [--source PATH] [--shapes PATH]
"""
from __future__ import annotations

import argparse
import gzip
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
SHAPES_URL = ('https://raw.githubusercontent.com/nvkelso/natural-earth-vector/'
              f'{COMMIT}/geojson/ne_110m_admin_0_countries.geojson')
SHAPES_SHA256 = '6866c877d39cba9c357620878839b336d569f8c662d3cfab4cb1dbe2d39c977f'
SHAPES_BLOB = '1e6ab74c7042f97013be69ceec798be8e1aff27d'
ASSETS = OUTPUT.parent / 'assets' / 'address-map'


def iso(p: dict) -> str | None:
    code = p['ISO_A2'] if re.fullmatch('[A-Z]{2}', p['ISO_A2']) else p['ISO_A2_EH']
    return code if re.fullmatch('[A-Z]{2}', code) else None


def shapes(raw: bytes) -> bytes:
    if hashlib.sha256(raw).hexdigest() != SHAPES_SHA256:
        raise SystemExit('Natural Earth 110m source does not match the pinned SHA-256')
    source = json.loads(raw)
    features = [{'type': 'Feature', 'properties': {'c': iso(f['properties'])}, 'geometry': f['geometry']}
                for f in source['features']]
    return json.dumps({'type': 'FeatureCollection', 'features': features}, separators=(',', ':')).encode()


def write_shapes(raw: bytes) -> None:
    body = shapes(raw)
    packed = gzip.compress(body, compresslevel=9, mtime=0)
    (ASSETS / 'country-shapes.geojson.gz').write_bytes(packed)
    manifest_path = ASSETS / 'manifest.json'
    manifest = json.loads(manifest_path.read_text(encoding='utf-8'))
    manifest['boundaries']['country-shapes.geojson'] = {
        'source': SHAPES_URL, 'source_git_blob': SHAPES_BLOB, 'source_sha256': SHAPES_SHA256,
        'license': 'Public domain',
        'derivation': 'Geometry unchanged; one property c = ISO_A2 (ISO_A2_EH when unassigned) or null',
        'bytes': len(body), 'sha256': hashlib.sha256(body).hexdigest(),
        'storage': 'country-shapes.geojson.gz', 'encoding': 'gzip',
        'compressed_bytes': len(packed), 'compressed_sha256': hashlib.sha256(packed).hexdigest(),
    }
    manifest_path.write_text(json.dumps(manifest, indent=2) + '\n', encoding='utf-8')


def points(raw: bytes) -> dict[str, tuple[str, float, float]]:
    if hashlib.sha256(raw).hexdigest() != SHA256:
        raise SystemExit('Natural Earth source does not match the pinned SHA-256')
    result = {}
    for feature in json.loads(raw)['features']:
        p = feature['properties']
        code = iso(p)
        if code is None or code in result:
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
    parser.add_argument('--source', type=Path, help='a local copy of the pinned 1:50m file')
    parser.add_argument('--shapes', type=Path, help='a local copy of the pinned 1:110m file to rebuild the shapes asset')
    args = parser.parse_args()
    if args.shapes:
        write_shapes(args.shapes.read_bytes())
        print('wrote country-shapes.geojson.gz and its manifest entry')
    if args.source:
        raw = args.source.read_bytes()
    else:
        with urllib.request.urlopen(URL, timeout=60) as response:
            raw = response.read(8 * 1024 * 1024)
    OUTPUT.write_text(render(points(raw)), encoding='utf-8')
    print(f'wrote {OUTPUT}')


if __name__ == '__main__':
    main()
