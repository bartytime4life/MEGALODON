"""CVE records from the CVE Program's cvelistV5 repository, kept locally for the CVEs that matter here.

The CVE Program publishes every CVE record in CVE JSON 5 format at https://github.com/CVEProject/cvelistV5,
refreshed about every 7 minutes, under the CVE Program Terms of Use (https://www.cve.org/Legal/TermsOfUse). Besides
the numbering authority's own container (description, weakness, scores, affected versions), many records carry
a CISA-ADP container with CISA's Stakeholder-Specific Vulnerability Categorization (SSVC) decision points:

* Exploitation: none, poc (public proof of concept) or active (exploited in the wild);
* Automatable: yes or no (whether an attacker can reliably repeat steps 1-4 of the kill chain at scale);
* Technical Impact: partial or total (control the attacker gets over the affected component),

and, for catalogue entries, the CISA KEV date added. Together with KEV and EPSS these say which fix comes first.

Since April 2026 (the CVE Program's Supplier ADP pilot, https://github.com/CVEProject/sadp-pilot) a downstream
supplier can add a container of its own (``x_adpType`` ``supplier``, short name ``<supplier>-SADP``; Red Hat and
Siemens so far) saying whether and how its products are affected by the upstream flaw: a VEX-like product status,
often with the supplier's own severity rating and a link to its CSAF VEX document. The summary keeps up to
MAX_SUPPLIERS of these as ``suppliers``, reduced to the same fixed fields as the numbering authority's products. A
supplier's word is about the supplier's products only, not about another build of the same software.

`megalodon cve`:

* ``lookup CVE ... | --from FILE`` fetches each record that is not kept yet through the knowledge library's
  fixed, allowlisted, size- and time-bounded download worker (one exact address per CVE ID), keeps a checked
  summary (mode 600) and prints the summaries. ``--offline`` reads kept summaries only;
* ``refresh`` reads the repository's rolling 30-day change log (cves/deltaLog.json) and fetches again only the
  kept records that changed since they were kept.

A record is untrusted text: it is size-checked, parsed with the bounded JSON reader, reduced to fixed fields
and printable text, and never rendered as markup. A record describes a flaw, not this machine: it does not say
the flaw is present, reachable or exploitable here.
"""
from __future__ import annotations

from datetime import datetime, timezone
import fcntl
import json
import os
from pathlib import Path
import re
import stat
import tempfile
from threading import Event, Lock, Thread

from .knowledge_sources import CVE_DELTA_URL, RAW, bounded_json, clean

SCHEMA = 'megalodon-cve-summary-v1'
REPORT_SCHEMA = 'megalodon-cve-report-v1'
ATTRIBUTION = ('CVE records from the CVE Program (https://www.cve.org), CVE Program Terms of Use; SSVC and KEV '
               'decision points from the CISA ADP container; supplier product status from Supplier ADP containers')
DEFAULT_FOLDER = '~/.local/share/megalodon/cve'
MAX_RECORD_BYTES = 4 * 1024 * 1024
MAX_DELTA_BYTES = 64 * 1024 * 1024
MAX_LOOKUP = 500
MAX_FETCH = 200
MAX_FROM_BYTES = 16 * 1024 * 1024
MAX_PRODUCTS = 16
MAX_VERSIONS = 12
MAX_SUPPLIERS = 8
MAX_SUPPLIER_PRODUCTS = 4
MAX_SUPPLIER_VERSIONS = 4
MAX_KEPT_BYTES = 256 * 1024
MAX_VEX_LINKS = 4
CVE = re.compile(r'CVE-((?:199|20[0-9])[0-9])-([0-9]{4,8})')
CWE = re.compile(r'CWE-[0-9]{1,6}')
SSVC_KEYS = {'exploitation': ('none', 'poc', 'active'), 'automatable': ('no', 'yes'),
             'technical impact': ('partial', 'total')}
CVSS_KEYS = ('cvssV4_0', 'cvssV3_1', 'cvssV3_0', 'cvssV2_0')
STAMP = re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2}(?:T[0-9:.]{2,15}Z?)?')
MISSING = 'no kept record: run `megalodon cve lookup` without --offline to fetch it'


class CveError(ValueError):
    pass


def _now():
    return datetime.now(timezone.utc)


def _iso(moment):
    return moment.strftime('%Y-%m-%dT%H:%M:%SZ')


def record_url(cve):
    match = CVE.fullmatch(cve) if type(cve) is str else None
    if not match:
        raise CveError('a CVE ID looks like CVE-2024-3400')
    year, number = match.groups()
    return RAW + f'CVEProject/cvelistV5/main/cves/{year}/{int(number) // 1000}xxx/{cve}.json'


def _text(value, limit):
    return ' '.join(clean(value, limit * 2).split())[:limit] if isinstance(value, str) else ''


def _stamp(value):
    return value[:24] if isinstance(value, str) and STAMP.fullmatch(value[:24]) else None


def _english(items, key='value', limit=1200):
    if not isinstance(items, list):
        return ''
    chosen = [i for i in items if isinstance(i, dict) and str(i.get('lang', '')).lower().startswith('en')]
    for item in chosen or [i for i in items if isinstance(i, dict)]:
        text = _text(item.get(key), limit)
        if text:
            return text
    return ''


def _cvss(metrics, source):
    found = []
    for metric in metrics if isinstance(metrics, list) else ():
        if not isinstance(metric, dict):
            continue
        for key in CVSS_KEYS:
            data = metric.get(key)
            if not isinstance(data, dict):
                continue
            score = data.get('baseScore')
            if type(score) not in (int, float) or not 0 <= score <= 10:
                continue
            severity = data.get('baseSeverity')
            vector = data.get('vectorString')
            found.append(dict(version=key[5:].replace('_', '.'), score=float(score), source=source,
                              severity=severity.upper() if isinstance(severity, str) and severity.isalpha()
                              and len(severity) <= 10 else None,
                              vector=vector if isinstance(vector, str) and len(vector) <= 200
                              and re.fullmatch(r'[A-Za-z0-9:/.()_-]+', vector) else None))
    return found


def _cwes(problem_types):
    found = []
    for problem in problem_types if isinstance(problem_types, list) else ():
        for item in (problem.get('descriptions') if isinstance(problem, dict) else None) or ():
            if isinstance(item, dict):
                for key in ('cweId', 'description'):
                    value = item.get(key)
                    match = CWE.search(value) if isinstance(value, str) else None
                    if match and match.group() not in found:
                        found.append(match.group())
    return found[:8]


def _ssvc(metric):
    other = metric.get('other') if isinstance(metric, dict) else None
    if not isinstance(other, dict) or other.get('type') != 'ssvc' or not isinstance(other.get('content'), dict):
        return None
    content, values = other['content'], {}
    for option in content.get('options') if isinstance(content.get('options'), list) else ():
        if isinstance(option, dict) and len(option) == 1:
            (key, value), = option.items()
            key = str(key).lower()
            if key in SSVC_KEYS and isinstance(value, str) and value.lower() in SSVC_KEYS[key]:
                values[key.replace(' ', '_')] = value.lower()
    if not values:
        return None
    return dict(values, timestamp=_stamp(content.get('timestamp')), version=_text(content.get('version'), 16) or None)


def _affected(items, max_products=MAX_PRODUCTS, max_versions=MAX_VERSIONS):
    products, more = [], 0
    for item in items if isinstance(items, list) else ():
        if not isinstance(item, dict):
            continue
        if len(products) >= max_products:
            more += 1
            continue
        versions = []
        for version in item.get('versions') if isinstance(item.get('versions'), list) else ():
            if not isinstance(version, dict) or len(versions) >= max_versions:
                continue
            row = {k: _text(version.get(k), 64) for k in ('version', 'lessThan', 'lessThanOrEqual', 'versionType')}
            status = version.get('status')
            row['status'] = status if status in ('affected', 'unaffected', 'unknown') else 'unknown'
            versions.append({k: v for k, v in row.items() if v})
        default = item.get('defaultStatus')
        products.append(dict(vendor=_text(item.get('vendor'), 80), product=_text(item.get('product'), 120),
                             package=_text(item.get('packageName'), 120),
                             default_status=default if default in ('affected', 'unaffected', 'unknown') else None,
                             versions=versions))
    return products, more


def _is_supplier(adp, provider):
    """A Supplier ADP container: marked by x_adpType (container or provider metadata) or a *-SADP short name."""
    short = provider.get('shortName')
    return ('supplier' in (adp.get('x_adpType'), provider.get('x_adpType'))
            or (isinstance(short, str) and short.endswith('-SADP')))


def _verdict(items):
    """One word for all of a supplier's products, read before any is cut for size: affected, not affected, mixed
    (some of each) or unknown."""
    known = ('affected', 'unaffected')
    seen = set()
    for item in items if isinstance(items, list) else ():
        if not isinstance(item, dict):
            continue
        if item.get('defaultStatus') in known:
            seen.add(item['defaultStatus'])
        for version in item.get('versions') if isinstance(item.get('versions'), list) else ():
            if isinstance(version, dict) and version.get('status') in known:
                seen.add(version['status'])
    if seen == {'affected'}:
        return 'affected'
    if seen == {'unaffected'}:
        return 'not affected'
    return 'mixed' if seen else 'unknown'


def _supplier(adp, provider):
    short = provider.get('shortName') if isinstance(provider.get('shortName'), str) else ''
    name = short[:-5] if short.endswith('-SADP') else short
    products, more = _affected(adp.get('affected'), MAX_SUPPLIER_PRODUCTS, MAX_SUPPLIER_VERSIONS)
    rating = None
    for metric in adp.get('metrics') if isinstance(adp.get('metrics'), list) else ():
        other = metric.get('other') if isinstance(metric, dict) else None
        if (isinstance(other, dict) and isinstance(other.get('type'), str) and 'severity' in other['type'].lower()
                and isinstance(other.get('content'), dict)):
            rating = _text(other['content'].get('value'), 40) or rating
    vex = []
    for ref in adp.get('references') if isinstance(adp.get('references'), list) else ():
        if not isinstance(ref, dict) or len(vex) >= MAX_VEX_LINKS:
            continue
        tags = ref.get('tags') if isinstance(ref.get('tags'), list) else []
        url = ref.get('url')
        if (any(isinstance(t, str) and t.startswith('x_sadp-') for t in tags) and isinstance(url, str)
                and re.fullmatch(r'https://[A-Za-z0-9.-]{1,253}/[!-~]{0,400}', url)):
            vex.append(url)
    return dict(supplier=_text(name, 40) or '(unnamed supplier)', status=_verdict(adp.get('affected')), products=products,
                products_more=more,
                severity=rating, vex=vex, updated=_stamp(provider.get('dateUpdated')))


def summarize(cve, raw):
    """A checked, fixed-field summary of one CVE JSON 5 record, or CveError."""
    record_url(cve)
    if type(raw) is not bytes or not raw or len(raw) > MAX_RECORD_BYTES:
        raise CveError(f'{cve}: record is empty or larger than {MAX_RECORD_BYTES} bytes')
    try:
        data = bounded_json(raw)
    except (ValueError, RecursionError):
        raise CveError(f'{cve}: record is not bounded UTF-8 JSON') from None
    meta = data.get('cveMetadata') if isinstance(data, dict) else None
    containers = data.get('containers') if isinstance(data, dict) else None
    version = data.get('dataVersion') if isinstance(data, dict) else None
    if (not isinstance(meta, dict) or not isinstance(containers, dict) or data.get('dataType') != 'CVE_RECORD'
            or not isinstance(version, str) or not re.fullmatch(r'5\.[0-9]{1,2}(?:\.[0-9]{1,2})?', version)):
        raise CveError(f'{cve}: not a CVE JSON 5 record')
    if meta.get('cveId') != cve:
        raise CveError(f'{cve}: the record names another CVE ID')
    state = meta.get('state')
    if state not in ('PUBLISHED', 'REJECTED'):
        raise CveError(f'{cve}: unknown record state')
    cna = containers.get('cna') if isinstance(containers.get('cna'), dict) else {}
    summary = dict(schema=SCHEMA, cve=cve, state=state, data_version=version,
                   assigner=_text(meta.get('assignerShortName'), 40), published=_stamp(meta.get('datePublished')),
                   updated=_stamp(meta.get('dateUpdated')))
    if state == 'REJECTED':
        summary['description'] = _english(cna.get('rejectedReasons'))
        return summary
    products, more = _affected(cna.get('affected'))
    summary.update(title=_text(cna.get('title'), 200), description=_english(cna.get('descriptions')),
                   cwe=_cwes(cna.get('problemTypes')), cvss=_cvss(cna.get('metrics'), 'cna'),
                   affected=products, affected_more=more, ssvc=None, kev_date_added=None, suppliers=[])
    for adp in containers.get('adp') if isinstance(containers.get('adp'), list) else ():
        if not isinstance(adp, dict):
            continue
        provider = adp.get('providerMetadata') if isinstance(adp.get('providerMetadata'), dict) else {}
        if _is_supplier(adp, provider):
            if len(summary['suppliers']) < MAX_SUPPLIERS:
                summary['suppliers'].append(_supplier(adp, provider))
            continue
        if provider.get('shortName') != 'CISA-ADP':
            continue
        for metric in adp.get('metrics') if isinstance(adp.get('metrics'), list) else ():
            summary['ssvc'] = _ssvc(metric) or summary['ssvc']
            other = metric.get('other') if isinstance(metric, dict) else None
            if isinstance(other, dict) and other.get('type') == 'kev' and isinstance(other.get('content'), dict):
                summary['kev_date_added'] = _stamp(other['content'].get('dateAdded'))
        summary['cvss'] += _cvss(adp.get('metrics'), 'cisa-adp')
        for cwe in _cwes(adp.get('problemTypes')):
            if cwe not in summary['cwe']:
                summary['cwe'].append(cwe)
    return summary


# ---------------------------------------------------------------- local copy

def _folder(folder=None, *, create=False):
    path = Path(folder or DEFAULT_FOLDER).expanduser()
    if create:
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
    if path.exists():
        info = path.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise CveError(f'the CVE folder {path} must be a private directory owned by you')
    return path


def _path(folder, cve):
    return folder / 'records' / f'{cve}.json'


def _read(folder, cve):
    path = _path(folder, cve)
    try:
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077 \
                or info.st_size > MAX_KEPT_BYTES:
            return None
        data = json.loads(path.read_text(encoding='utf-8'))
    except (OSError, ValueError, RecursionError):
        return None
    if type(data) is not dict or data.get('schema') != SCHEMA or data.get('cve') != cve:
        return None
    return data


def _write(path, data):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    handle, temporary = tempfile.mkstemp(prefix='.cve-', dir=path.parent)
    try:
        os.fchmod(handle, 0o600)
        with os.fdopen(handle, 'wb') as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    except BaseException:
        if os.path.exists(temporary):
            os.unlink(temporary)
        raise


class _Locked:
    def __init__(self, folder):
        self.path = folder / '.lock'

    def __enter__(self):
        self.handle = os.open(self.path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        fcntl.flock(self.handle, fcntl.LOCK_EX)
        return self

    def __exit__(self, *_exc):
        fcntl.flock(self.handle, fcntl.LOCK_UN)
        os.close(self.handle)


def _check_ids(cves):
    cves = list(dict.fromkeys(cves))
    if not cves or len(cves) > MAX_LOOKUP:
        raise CveError(f'give 1-{MAX_LOOKUP} CVE IDs')
    for cve in cves:
        record_url(cve)
    return cves


def cves_in(path):
    """Distinct CVE IDs in any local text or JSON file, such as a saved Ubuntu security notice."""
    with open(path, 'rb') as stream:
        raw = stream.read(MAX_FROM_BYTES + 1)
    if len(raw) > MAX_FROM_BYTES:
        raise CveError(f'{path} is larger than {MAX_FROM_BYTES} bytes')
    return list(dict.fromkeys(m.group() for m in CVE.finditer(raw.decode('utf-8', 'replace'))))


def kept(cves, *, folder=None):
    """Kept summaries for these CVE IDs, without any download: (records, missing)."""
    cves = _check_ids(cves)
    path = _folder(folder)
    records, missing = [], []
    for cve in cves:
        data = _read(path, cve) if path.is_dir() else None
        (records if data else missing).append(data or cve)
    return records, missing


def lookup(cves, *, folder=None, fetch=None, offline=False, now=None, stop=None):
    """Kept summaries, fetching up to MAX_FETCH missing records unless offline or until stop is set."""
    cves = _check_ids(cves)
    now = now or _now()
    if fetch is None:
        from .knowledge_sources import fetch
    path = _folder(folder, create=not offline)
    records, missing, failed, fetched = {}, [], {}, 0
    for cve in cves:
        data = _read(path, cve) if path.is_dir() else None
        if data:
            records[cve] = data
        elif offline or fetched >= MAX_FETCH or (stop is not None and stop.is_set()):
            missing.append(cve)
        else:
            fetched += 1
            try:
                records[cve] = _fetch_one(path, cve, fetch, now, stop)
            except (CveError, ValueError, OSError) as exc:
                failed[cve] = str(exc)[:200] if isinstance(exc, CveError) else 'not published or not reachable'
    gaps = []
    if missing:
        gaps.append(f'{len(missing)} CVE IDs have no kept record' + ('' if offline else
                    f' (at most {MAX_FETCH} are fetched per run)'))
    return dict(schema=REPORT_SCHEMA, attribution=ATTRIBUTION, records=[records[c] for c in cves if c in records],
                missing=missing, failed=failed, gaps=gaps,
                note='A record describes a flaw, not this machine. Local exposure is unknown.')


def _fetch_one(path, cve, fetch, now, stop=None):
    url = record_url(cve)
    # With a stop event the download itself is cancelled when the HUD closes, not only the next one.
    raw, _tag = fetch(url, MAX_RECORD_BYTES) if stop is None else fetch(url, MAX_RECORD_BYTES, stop=stop)
    if stop is not None and stop.is_set():
        raise CveError(f'{cve}: download cancelled')
    if raw is None:
        raise CveError(f'{cve}: the server answered with no record')
    summary = dict(summarize(cve, raw), kept_at=_iso(now))
    data = json.dumps(summary, sort_keys=True).encode('utf-8')
    if len(data) > MAX_KEPT_BYTES:      # kept only if it can be read back
        raise CveError(f'{cve}: the summary is larger than {MAX_KEPT_BYTES} bytes and is not kept')
    with _Locked(path):
        _write(_path(path, cve), data)
    return summary


def refresh(*, folder=None, fetch=None, now=None):
    """Fetch again the kept records that the 30-day change log lists as changed after they were kept."""
    now = now or _now()
    if fetch is None:
        from .knowledge_sources import fetch
    path = _folder(folder)
    names = sorted(p.stem for p in (path / 'records').glob('CVE-*.json')) if (path / 'records').is_dir() else []
    held = {c: d for c in names if CVE.fullmatch(c) and (d := _read(path, c))}
    if not held:
        return dict(schema=REPORT_SCHEMA, kept=0, changed=[], refreshed=[], failed={}, attribution=ATTRIBUTION)
    raw, _tag = fetch(CVE_DELTA_URL, MAX_DELTA_BYTES)
    if raw is None:
        raise CveError('the change log answered with nothing')
    try:
        log = bounded_json(raw)
    except (ValueError, RecursionError):
        raise CveError('the change log is not bounded UTF-8 JSON') from None
    if not isinstance(log, list):
        raise CveError('the change log is not a list')
    latest, oldest = {}, None
    for batch in log:
        if not isinstance(batch, dict):
            continue
        fetched_at = _stamp(batch.get('fetchTime'))
        if fetched_at and (oldest is None or fetched_at < oldest):
            oldest = fetched_at
        for key in ('new', 'updated'):
            for item in batch.get(key) if isinstance(batch.get(key), list) else ():
                cve = item.get('cveId') if isinstance(item, dict) else None
                stamp = _stamp(item.get('dateUpdated')) if isinstance(item, dict) else None
                if cve in held and stamp and stamp > latest.get(cve, ''):
                    latest[cve] = stamp
    changed = sorted(c for c, stamp in latest.items() if stamp > (held[c].get('updated') or ''))
    refreshed, failed = [], {}
    for cve in changed[:MAX_FETCH]:
        try:
            _fetch_one(path, cve, fetch, now)
            refreshed.append(cve)
        except (CveError, ValueError, OSError) as exc:
            failed[cve] = str(exc)[:200] if isinstance(exc, CveError) else 'not reachable'
    gaps = []
    if len(changed) > MAX_FETCH:
        gaps.append(f'{len(changed) - MAX_FETCH} changed records wait for the next refresh')
    stale = sorted(c for c, d in held.items() if oldest and (d.get('kept_at') or '') < oldest)
    if stale:
        gaps.append(f'{len(stale)} kept records are older than the change log reaches back ({oldest}); '
                    'run `megalodon cve lookup` on them after removing their kept copies to recheck them fully')
    return dict(schema=REPORT_SCHEMA, kept=len(held), changed=changed, refreshed=refreshed, failed=failed,
                gaps=gaps, log_starts=oldest, attribution=ATTRIBUTION)


class Desk:
    """One background fetch at a time for the HUD; reads never download."""

    def __init__(self, folder=None, fetch=None, stop=None):
        self.folder, self.fetch = folder, fetch
        self.stop = stop if stop is not None else Event()
        self.lock = Lock()
        self.busy = False
        self.last = None
        self.thread = None

    def read(self, cves):
        records, missing = kept(cves, folder=self.folder)
        return dict(records=records, missing=missing, busy=self.busy, last=self.last, attribution=ATTRIBUTION,
                    note='A record describes a flaw, not this machine. Local exposure is unknown.')

    def start(self, cves):
        cves = _check_ids(cves)[:50]
        with self.lock:
            if self.busy or self.stop.is_set():
                # Not accepted: the caller keeps these IDs and asks again once the running fetch ends.
                return dict(busy=self.busy, accepted=False)
            self.busy = True

            def run():
                try:
                    result = lookup(cves, folder=self.folder, fetch=self.fetch, stop=self.stop)
                    self.last = dict(fetched=len(result['records']), failed=len(result['failed']), at=_iso(_now()))
                except (CveError, ValueError, OSError):
                    self.last = dict(fetched=0, failed=len(cves), at=_iso(_now()))
                finally:
                    self.busy = False
            self.thread = Thread(target=run, name='megalodon-cve-fetch', daemon=True)
            self.thread.start()
        return dict(busy=True, accepted=True)

    def close(self, timeout=20):
        """Stop before the next download and wait for the one in flight."""
        self.stop.set()
        with self.lock:
            thread = self.thread
        if thread:
            thread.join(timeout=timeout)
