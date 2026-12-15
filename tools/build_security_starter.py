#!/usr/bin/env python3
"""Rebuild the bounded offline pack from downloaded, reviewed publisher artifacts.

Input directory is a build workspace, never a user-selected runtime download.
Review source/license diffs before shipping a regenerated pack.
"""
import argparse
from datetime import datetime, timezone
from html import unescape
import json
from pathlib import Path
import re
import sys

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from megalodon.knowledge_sources import SOURCES, OWASP_FILES, OWASP, parse, digest, fetch,license_identity
from megalodon.rule_catalog import RULES
from megalodon.security_patterns import REFERENCE_LINKS


# Pin reviewed Enterprise bytes for the packaged subset only.
ATTACK_RELEASE = '20.1'
ATTACK_SHA256 = '539a843a7b53ed9749740b2123dddae3726b1a4831841c32aca740b011b910b5'
ATTACK_URL = SOURCES['attack']['url'].replace(
    'enterprise-attack.json', f'enterprise-attack-{ATTACK_RELEASE}.json')


def select_rows(key, rows):
    """Reserve space for rule references before filling the search subset."""
    terms=re.compile(r'inject|denial|network|traffic|scan|poison|exfil|credential|resource|service|anomal|agent|tool|permission|model',re.I)
    linked = {pair for pairs in REFERENCE_LINKS.values() for pair in pairs}
    required = set()
    if key == 'attack':
        required = {identifier for rule in RULES for identifier in rule.attack}
        required.update(identifier for source, identifier in linked if source == key)
        linked.update((key, identifier) for identifier in required)
    chosen = sorted(rows, key=lambda r: (
        (r['source'], r['identifier']) not in linked,
        not bool(terms.search(r['title'])), r['id']
    ))[:10 if key == 'owasp' else 48]
    missing = required - {row['identifier'] for row in chosen if row['source'] == key}
    if missing:
        raise ValueError(f'Missing starter ATT&CK references: {sorted(missing)}')
    return [dict(row, text=row['text'][:2000]) for row in chosen]


def starter_bytes(sources, entries):
    """Keep one reference per line for review without packaging indentation."""
    def compact(value):
        return json.dumps(value, ensure_ascii=False, separators=(',', ':'), allow_nan=False)

    rows = ',\n'.join(map(compact, entries))
    return ('{"schema":"megalodon-security-starter-v1","sources":' + compact(sources)
            + ',"entries":[\n' + rows + '\n]}\n').encode('utf-8')


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('directory',type=Path)
    args=parser.parse_args()
    root=args.directory
    owasp={}
    for name in OWASP_FILES:
        path=root/(name+'.md')
        if not path.exists(): path.write_bytes(fetch(OWASP+name+'.md',128*1024)[0])
        owasp[name]=path.read_text()
    (root/'owasp.json').write_text(json.dumps(owasp))
    names={'attack':'attack.json','atlas':'atlas.yaml','d3fend':'d3fend.json','owasp':'owasp.json','kev':'kev.json'}
    licenses={k:(root/(k+'-license.txt')).read_text() for k in ('attack','atlas','kev')}
    body=(root/'d3fend-license.html').read_text().split('<h1>Terms of Use</h1>',1)[1].split('</section>',1)[0]
    licenses['d3fend']=unescape(re.sub('<[^>]+>',' ',body)).strip()
    licenses['owasp']='OWASP GenAI Security Project contributors. Creative Commons Attribution-ShareAlike 4.0 International. https://creativecommons.org/licenses/by-sa/4.0/ . These excerpts have been selected and truncated for the MEGALODON offline pack. Adapted OWASP reference content remains CC-BY-SA-4.0; application code has its separate license.'
    all_rows=[];sources={}
    for key,name in names.items():
        raw=(root/name).read_bytes()
        if key == 'attack' and digest(raw) != ATTACK_SHA256:
            raise ValueError('Expected the reviewed Enterprise ATT&CK release')
        rows,edition=parse(key,raw)
        # Search-oriented starter; the UI states its subset coverage. Current
        # full supported catalogs are admitted only by the runtime update path.
        chosen = select_rows(key, rows)
        all_rows+=chosen
        sources[key]=dict(name=SOURCES[key]['name'],url=SOURCES[key]['url'],edition=edition,
            retrieved_at=datetime.now(timezone.utc).isoformat(),sha256=digest(raw),entries=len(chosen),
            license=SOURCES[key]['license'],license_text=licenses[key],
            attribution='CISA, U.S. Government' if key=='kev' else 'OWASP GenAI Security Project contributors' if key=='owasp' else 'The MITRE Corporation',
            coverage=f'Offline starter subset: {len(chosen)} of {len(rows)} supported published records')
        if key == 'attack':
            sources[key].update(release=ATTACK_RELEASE, url=ATTACK_URL)
        license_file='d3fend-license.html' if key=='d3fend' else 'owasp-readme.md' if key=='owasp' else key+'-license.txt'
        sources[key]['license_sha256']=license_identity(key,(root/license_file).read_bytes())
    target=Path('megalodon/reference/security-v1');target.mkdir(exist_ok=True)
    raw = starter_bytes(sources, all_rows)
    (target/'starter.json').write_bytes(raw)
    (target/'starter.sha256').write_text(digest(raw)+'\n')
    print(f'{len(all_rows)} references; {len(raw)} bytes; SHA-256 {digest(raw)}')


if __name__=='__main__':main()
