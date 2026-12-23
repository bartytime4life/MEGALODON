"""Allowlisted public reference adapters. Downloaded text never supplies code or policy."""
from __future__ import annotations

import hashlib
import html
import json
from pathlib import Path
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
from urllib.parse import urlsplit

RAW = 'https://raw.githubusercontent.com/'
ATLAS = RAW + 'mitre-atlas/atlas-data/main/dist/v6/'
OWASP = RAW + 'GenAI-Security-Project/GenAI-LLM-Top10/main/2026/final/'
OWASP_FILES = ('LLM01_PromptInjection', 'LLM02_SensitiveInformationDisclosure',
               'LLM03_ExcessiveAgency', 'LLM04_SupplyChain', 'LLM05_DataModelPoisoning',
               'LLM06_UnboundedConsumption', 'LLM07_Misinformation', 'LLM08_HiddenContextExposure',
               'LLM09_VectorAndEmbeddingWeaknesses', 'LLM10_ImproperOutputHandling')
SOURCES = {
    'attack': dict(name='MITRE ATT&CK', url=RAW+'mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json',
                   license='MITRE ATT&CK license', limit=80*1024**2),
    'atlas': dict(name='MITRE ATLAS', url=ATLAS+'ATLAS-latest.yaml', license='Apache-2.0', limit=8*1024**2),
    'd3fend': dict(name='MITRE D3FEND', url='https://d3fend.mitre.org/ontologies/d3fend.json',
                   license='MITRE D3FEND license', limit=16*1024**2),
    'owasp': dict(name='OWASP GenAI', url=OWASP, license='CC-BY-SA-4.0', limit=1024**2),
    'kev': dict(name='CISA KEV', url=RAW+'cisagov/kev-data/develop/known_exploited_vulnerabilities.json',
                license='CC0-1.0', limit=16*1024**2),
}
MAX_ENTRIES = 40000
# Incident atlas lists (megalodon/incident_atlas.py). Same worker, same refusals.
RANSOMWARE_URL = 'https://api.ransomware.live/v2/recentvictims'
EUREPOC_URL = 'https://zenodo.org/records/14965395/files/eurepoc_global_dataset_1_3.csv?download=1'
# FIRST's daily EPSS scores (megalodon/epss.py), fetched only by `megalodon epss update`.
EPSS_URL = 'https://epss.empiricalsecurity.com/epss_scores-current.csv.gz'
# FIRST serves the current file as a redirect to the dated daily file on the same host.
EPSS_DAILY = re.compile(r'https://epss\.empiricalsecurity\.com/epss_scores-20[0-9]{2}-[01][0-9]-[0-3][0-9]\.csv\.gz')
# Canonical's Ubuntu security data as OSV (megalodon/ubuntu_notices.py), fetched only by `megalodon vulns notices
# update`. One archive of about 70 MB, so it has a size and a time limit of its own.
NOTICES_URL = 'https://security-metadata.canonical.com/osv/osv-all.tar.xz'
NOTICES_LIMIT = 256*1024**2
KEV_CVE_ID = re.compile(r'CVE-[0-9]{4}-[0-9]{4,8}')
# Publisher headline feeds (megalodon/news.py), fetched only by an owner's news check or schedule.
# NCSC UK: Open Government Licence v3.0 (ncsc.gov.uk/section/about-this-website/terms-and-conditions).
# CERT-EU: CC BY 4.0 under Commission Decision 2011/833/EU (cert.europa.eu/legal-notice).
HEADLINE_FEEDS = {
    'ncsc': 'https://www.ncsc.gov.uk/api/1/services/v1/all-rss-feed.xml',
    'certeu': 'https://cert.europa.eu/publications/security-advisories-rss',
}
# MISP warninglists (megalodon/warninglists.py, CC0 1.0), fetched only by `megalodon feeds warninglists --update`
# and refreshed by `feeds refresh` once a kept copy is a week old. A closed set of list names.
WARNINGLIST_URL = RAW + 'MISP/misp-warninglists/main/lists/{}/list.json'
WARNINGLIST_NAMES = ('akamai', 'amazon-aws', 'cisco_top1000', 'cisco_top10k', 'cloudflare', 'fastly', 'google',
                     'microsoft-azure', 'multicast', 'public-dns-hostname', 'public-dns-v4', 'public-dns-v6',
                     'rfc1918', 'rfc3849', 'rfc5735', 'rfc6598', 'rfc6761', 'second-level-tlds', 'tranco10k',
                     'url-shortener')
# CVE Program records (megalodon/cve_records.py), one record per CVE ID, and the rolling 30-day change log.
CVE_RECORD = re.compile(re.escape(RAW) + r'CVEProject/cvelistV5/main/cves/((?:199|20[0-9])[0-9])/([0-9]{1,5})xxx/'
                        r'CVE-\1-([0-9]{4,8})\.json')
CVE_DELTA_URL = RAW + 'CVEProject/cvelistV5/main/cves/deltaLog.json'
LICENSE_URLS = {
    'attack': RAW+'mitre-attack/attack-stix-data/master/LICENSE.txt',
    'atlas': RAW+'mitre-atlas/atlas-data/main/LICENSE',
    'd3fend': 'https://d3fend.mitre.org/tou/',
    'kev': RAW+'cisagov/kev-data/develop/LICENSE',
    'owasp': RAW+'GenAI-Security-Project/GenAI-LLM-Top10/main/README.md',
}
WORKER = ("import runpy,sys;root=sys.argv.pop(1);root in sys.path or sys.path.insert(0,root);"
          "runpy.run_module('megalodon.knowledge_sources',run_name='__main__',alter_sys=True)")


def license_identity(source, raw):
    text=raw.decode('utf-8')
    if source=='d3fend':
        text=text.split('<h1>Terms of Use</h1>',1)[1].split('</section>',1)[0]
        text=html.unescape(re.sub('<[^>]+>',' ',text))
    elif source=='owasp':
        text=text.split('## License',1)[1].split('\n## ',1)[0]
    return digest(' '.join(text.split()).encode())


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def clean(value, maximum=8000):
    if not isinstance(value, str):
        return ''
    return ''.join(c for c in value if c.isprintable() or c in '\n\t')[:maximum]


def text_value(value):
    if isinstance(value, dict):
        return text_value(value.get('@value', ''))
    if isinstance(value, list):
        return ' '.join(text_value(v) for v in value)
    return clean(value)


def approved_url(url):
    fixed = {s['url'] for k, s in SOURCES.items() if k != 'owasp'}
    return (url in fixed or url in LICENSE_URLS.values() or url in (RANSOMWARE_URL, EUREPOC_URL, EPSS_URL, NOTICES_URL) or url in {OWASP + f + '.md' for f in OWASP_FILES}
            or re.fullmatch(re.escape(ATLAS)+r'ATLAS-20[0-9]{2}\.(?:0[1-9]|1[0-2])\.yaml', url) is not None
            or EPSS_DAILY.fullmatch(url) is not None
            or url in {WARNINGLIST_URL.format(n) for n in WARNINGLIST_NAMES} or url == CVE_DELTA_URL
            or url in HEADLINE_FEEDS.values()
            or _cve_record_url(url))


def _bounds(url):
    """(most bytes, most seconds) for one download."""
    return (NOTICES_LIMIT, 1200) if url == NOTICES_URL else (80*1024**2, 90)


def _cve_record_url(url):
    match = CVE_RECORD.fullmatch(url)
    return match is not None and int(match.group(3)) // 1000 == int(match.group(2)) and \
        match.group(2) == str(int(match.group(2)))


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class EpssRedirect(urllib.request.HTTPRedirectHandler):
    """One hop, and only from FIRST's current-scores address to a dated daily file on the same host."""
    max_redirections = 1

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if req.full_url != EPSS_URL or not EPSS_DAILY.fullmatch(newurl):
            return None
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _fetch(url, limit, etag=None, *, stop=None):
    """Exact HTTPS destinations, no proxy/redirect, conditional reads, bounded time/size."""
    if not approved_url(url):
        raise ValueError('Unapproved knowledge source')
    headers = {'User-Agent': 'MEGALODON-public-reference/1', 'Accept-Encoding': 'identity'}
    if isinstance(etag, str) and len(etag) <= 256 and etag.isprintable():
        headers['If-None-Match'] = etag
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                                         EpssRedirect() if url == EPSS_URL else NoRedirect())
    try:
        response = opener.open(urllib.request.Request(url, headers=headers), timeout=15)
    except urllib.error.HTTPError as exc:
        if exc.code == 304:
            return None, etag
        raise ValueError('Public source is unavailable') from None
    with response:
        if response.status != 200 or response.headers.get('Content-Encoding', 'identity') != 'identity':
            raise ValueError('Unsupported source response')
        size = response.headers.get('Content-Length')
        if size and (not size.isdecimal() or int(size) > limit):
            raise ValueError('Public source exceeds its size limit')
        chunks, count, started = [], 0, time.monotonic()
        while True:
            if (stop and stop.is_set()) or time.monotonic()-started > _bounds(url)[1]:
                raise ValueError('Knowledge download cancelled or timed out')
            block = response.read1(min(65536, limit-count+1))
            if not block:
                break
            chunks.append(block)
            count += len(block)
            if count > limit:
                raise ValueError('Public source exceeds its size limit')
        tag = response.headers.get('ETag')
        return b''.join(chunks), tag if tag and len(tag) <= 256 and tag.isprintable() else None


def fetch(url, limit, etag=None, *, stop=None):
    """A disposable fixed worker gives connect, headers and body a hard deadline."""
    if not approved_url(url) or type(limit) is not int or not 1<=limit<=_bounds(url)[0]:
        raise ValueError('Unapproved knowledge request')
    if stop and stop.is_set():raise ValueError('Download cancelled')
    # Isolated mode: no working directory, user site or PYTHON* variables on the
    # import path. Only this package's own parent directory is added, so source
    # checkouts and installed environments both load the same reviewed code.
    process=subprocess.Popen([sys.executable,'-I','-c',WORKER,str(Path(__file__).resolve().parents[1]),url,str(limit),etag or ''],
                             cwd='/',stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,stdin=subprocess.DEVNULL)
    deadline=time.monotonic()+_bounds(url)[1]
    try:
        while True:
            if (stop and stop.is_set()) or time.monotonic()>=deadline:
                raise ValueError('Knowledge download cancelled or timed out')
            try:
                output,_=process.communicate(timeout=min(.25,max(.001,deadline-time.monotonic())))
                break
            except subprocess.TimeoutExpired:continue
        if process.returncode or len(output)>limit+1024:raise ValueError('Public source is unavailable')
        header,raw=output.split(b'\n',1)
        meta=json.loads(header)
        return (None if meta['unchanged'] else raw),meta['etag']
    finally:
        if process.poll() is None:process.kill()
        process.communicate()


def bounded_json(raw):
    # One encoding for the structural scanner and decoder. json.loads(bytes)
    # otherwise also accepts UTF-16/32, bypassing byte-level string boundaries.
    if b'\x00' in raw:raise ValueError('Knowledge JSON must use UTF-8')
    raw.decode('utf-8')
    # Count containers, fields and nesting before json.loads allocates objects.
    # Strings are skipped using bounded byte searches, without materializing them.
    punctuation=re.compile(rb'["{}\[\],:]')
    position=depth=containers=separators=escapes=0
    while match:=punctuation.search(raw,position):
        token=match.group();position=match.end()
        if token==b'"':
            start=position
            while True:
                finish=raw.find(b'"',position)
                if finish<0 or finish-start>1024*1024:raise ValueError('Invalid or oversized JSON string')
                slash=finish-1
                while slash>=start and raw[slash]==92:slash-=1
                escapes+=finish-slash-1
                if escapes>2000000:raise ValueError('JSON escape limit exceeded')
                position=finish+1
                if (finish-slash-1)%2==0:break
        elif token in (b'{',b'['):
            containers+=1;depth+=1
            if containers>300000 or depth>32:raise ValueError('JSON structure limit exceeded')
        elif token in (b'}',b']'):depth-=1
        else:
            separators+=1
            if separators>2000000:raise ValueError('JSON field limit exceeded')
    return json.loads(raw)


def entry(source, edition, identifier, title, body, url, *, links=()):
    if not re.fullmatch(r'[A-Za-z0-9._-]{1,100}', identifier) or not re.fullmatch(r'[A-Za-z0-9._-]{1,100}', edition):
        raise ValueError('Unsupported knowledge identity')
    if source not in SOURCES or urlsplit(url).scheme != 'https':
        raise ValueError('Invalid reference source')
    if not clean(title, 200) or not clean(body):
        raise ValueError('Reference has no readable content')
    return dict(id=f'{source}@{edition}:{identifier}', source=source, edition=edition,
                identifier=identifier, title=clean(title, 200), text=clean(body), url=url,
                links=list(links)[:128])


def attack_description(row):
    """Keep source platform applicability searchable, never infer host identity."""
    description = row['description']
    platforms = row.get('x_mitre_platforms')
    if platforms is None:
        return description
    if (not isinstance(platforms, list) or len(platforms) > 32
            or any(not isinstance(p, str) or not p.strip() or len(p) > 64 for p in platforms)):
        raise ValueError('Invalid ATT&CK platform metadata')
    labels = sorted({clean(p, 64) for p in platforms})
    if not labels:
        return description
    return ('Source-listed platforms: ' + ', '.join(labels)
            + '. Reference applicability only; not an observed host operating system.\n' + description)


def parse(source, raw):
    """Return bounded normalized documents and their source edition; no dynamic adapters."""
    if source not in SOURCES or len(raw) > SOURCES[source]['limit']:
        raise ValueError('Unsupported or oversized knowledge source')
    if source == 'atlas':
        # No constructors, aliases or recursive graphs from remote YAML. Scan
        # first to bound work before building a safe, plain-data object tree.
        import yaml
        from yaml.tokens import AliasToken, AnchorToken, TagToken, BlockMappingStartToken, BlockSequenceStartToken, FlowMappingStartToken, FlowSequenceStartToken, BlockEndToken, FlowMappingEndToken, FlowSequenceEndToken
        depth=0
        for n, token in enumerate(yaml.scan(raw)):
            if n > 300000 or isinstance(token, (AliasToken, AnchorToken, TagToken)):
                raise ValueError('Unsupported YAML graph')
            if isinstance(token,(BlockMappingStartToken,BlockSequenceStartToken,FlowMappingStartToken,FlowSequenceStartToken)):depth+=1
            elif isinstance(token,(BlockEndToken,FlowMappingEndToken,FlowSequenceEndToken)):depth-=1
            if depth>32:raise ValueError('YAML nesting limit exceeded')
        value = yaml.safe_load(raw)
        if not isinstance(value, dict) or str(value.get('format-version')) != '6.0.0':
            raise ValueError('Unsupported ATLAS format')
        edition = value['collection']['version']
        result = []
        for kind in ('techniques', 'mitigations', 'case-studies'):
            for identifier, row in value[kind].items():
                links = []
                for relation, targets in value.get('relationships', {}).get(identifier, {}).items():
                    links += [(relation, r['target']) for r in targets if r.get('target')]
                result.append(entry(source, edition, identifier, row['name'], row['description'],
                                    f'https://atlas.mitre.org/{kind}/{identifier}', links=links))
    elif source == 'owasp':
        value = bounded_json(raw)
        if set(value) != set(OWASP_FILES):
            raise ValueError('Incomplete OWASP edition')
        edition = '2026'
        result = [entry(source, edition, name[:5], name[6:], body, OWASP+name+'.md')
                  for name, body in value.items()]
    else:
        value = bounded_json(raw)
        if source == 'attack':
            if value.get('type') != 'bundle' or not isinstance(value.get('objects'), list):
                raise ValueError('Unsupported ATT&CK bundle')
            objects = value['objects']
            edition = max(r.get('modified', '0')[:10] for r in objects)
            rows = [r for r in objects if r.get('type') in {'attack-pattern', 'course-of-action'}
                    and not r.get('revoked') and not r.get('x_mitre_deprecated')]
            ids = {r['id']:next((v['external_id'] for v in r.get('external_references', [])
                   if v.get('source_name') == 'mitre-attack' and v.get('external_id')), None) for r in rows}
            relations = {}
            for r in objects:
                if r.get('type') == 'relationship' and ids.get(r.get('target_ref')) and ids.get(r.get('source_ref')):
                    relations.setdefault(r['source_ref'], []).append((r['relationship_type'], ids[r['target_ref']]))
            result = [entry(source, edition, ids[r['id']], r['name'], attack_description(r),
                            'https://attack.mitre.org/'+('techniques/' if r['type']=='attack-pattern' else 'mitigations/')+
                            ids[r['id']].replace('.', '/')+'/', links=relations.get(r['id'], []))
                      for r in rows if ids[r['id']]]
        elif source == 'kev':
            rows = value['vulnerabilities']
            if value['count'] != len(rows) or not isinstance(value['catalogVersion'], str):
                raise ValueError('Incomplete KEV catalog')
            edition = value['catalogVersion']
            result = []
            for r in rows:
                if not KEV_CVE_ID.fullmatch(r['cveID']):
                    raise ValueError('Invalid CVE identity')
                body = (f"{r['vendorProject']} / {r['product']}. {r['shortDescription']}\n"
                        f"Required action: {r['requiredAction']}\nAdded: {r['dateAdded']}. "
                        'Applicability requires an explicit CVE or verified affected product and version; name similarity is insufficient.')
                result.append(entry(source, edition, r['cveID'], r['vulnerabilityName'], body,
                                    'https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve='+r['cveID']))
        else:
            graph = value['@graph']
            edition = next((text_value(r['owl:versionInfo']) for r in graph if 'owl:versionInfo' in r), None)
            if not edition:
                raise ValueError('Missing D3FEND edition')
            result = []
            # Include D3FEND's own defined concepts, not copied third-party graphs.
            for r in graph:
                identifier = r.get('@id', '')
                body = text_value(r.get('d3f:definition', ''))
                if identifier.startswith('d3f:') and body and not re.match(r'd3f:(?:T[0-9]|AML\.|SPARTA)', identifier):
                    result.append(entry(source, edition, identifier[4:], text_value(r.get('rdfs:label')), body,
                                        'https://d3fend.mitre.org/technique/d3f:'+identifier[4:]+'/'))
    if not 1 <= len(result) <= MAX_ENTRIES or len({r['id'] for r in result}) != len(result):
        raise ValueError('Incomplete or duplicate source identities')
    return result, edition


if __name__=='__main__':
    # Fixed data download worker, no downloaded code or shell command execution.
    try:
        import resource
        resource.setrlimit(resource.RLIMIT_AS,(384*1024**2,384*1024**2))
        resource.setrlimit(resource.RLIMIT_CPU,(60,60))
        body,tag=_fetch(sys.argv[1],int(sys.argv[2]),sys.argv[3] or None)
        sys.stdout.buffer.write(json.dumps(dict(unchanged=body is None,etag=tag)).encode()+b'\n'+(body or b''))
    except Exception:
        raise SystemExit(1) from None
