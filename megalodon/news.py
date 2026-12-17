"""Owner-requested public headline cache. No URLs, paths or tools from requests."""
from __future__ import annotations

from datetime import date
import json
import os
from pathlib import Path
import re
from secrets import token_hex
import stat
from threading import RLock, Thread

from . import execution_boundary
from .knowledge_sources import KEV_CVE_ID, LICENSE_URLS, SOURCES, bounded_json, license_identity
from .local_install import _atomic_write, _owned_directory, _validate_directory_chain

SCHEMA = 'megalodon-news-v1'
CACHE_LIMIT = 512 * 1024
MAX_ITEMS = 100
CADENCES = (0, 6, 24)
MINIMUM = 1800
KEV_LINK = 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve='
# None means no verified permission on file. Directory and file readers
# never become network adapters through a setting or a publisher-provided URL.
CATALOG = {
    'kev': dict(license='CC0-1.0', terms=LICENSE_URLS['kev'], cap=SOURCES['kev']['limit'],
                cadence=CADENCES, url=SOURCES['kev']['url'], mode='worker'),
    'cisa': dict(license=None, terms=None, cap=0, cadence=(0,), mode='link',
                 url='https://www.cisa.gov/news-events/cybersecurity-advisories'),
    'ncsc': dict(license=None, terms=None, cap=0, cadence=(0,), mode='link',
                 url='https://www.ncsc.gov.uk/'),
    'certeu': dict(license=None, terms=None, cap=0, cadence=(0,), mode='link',
                   url='https://www.cert.europa.eu/'),
    'usn': dict(license=None, terms=None, cap=2097152, cadence=(0,), mode='browser',
                url='https://ubuntu.com/security/notices.json?limit=10'),
    'microsoft': dict(license=None, terms=None, cap=1048576, cadence=(0,), mode='browser',
                      url='https://api.msrc.microsoft.com/cvrf/v3.0/updates'),
    'cisco': dict(license=None, terms=None, cap=524288, cadence=(0,), mode='browser',
                  url='https://www.cisco.com/.well-known/csaf/changes.csv'),
    'abb': dict(license=None, terms=None, cap=1048576, cadence=(0,), mode='browser',
                url='https://psirt.abb.com/csaf/abb-csaf-feed-tlp-white.json'),
    'ransomware': dict(license='Non-commercial, attribution required, no redistribution',
                       terms='https://www.ransomware.live/t&c', cap=8388608, cadence=(0, 1, 6, 24),
                       mode='atlas', url='https://api.ransomware.live/v2/recentvictims'),
}
TECHNIQUE = re.compile(r'\bT[0-9]{4}(?:\.[0-9]{3})?\b')
PACKAGE = re.compile(r'[a-z0-9][a-z0-9.+-]{0,95}')


def _require(ok):
    if not ok:
        raise ValueError('Unsupported news metadata')


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        _require(key not in result)
        result[key] = value
    return result


def _json(raw):
    try:
        # Enforce the worker's structural budgets, then reject ambiguous keys.
        bounded_json(raw)
        return json.loads(raw.decode('utf-8'), object_pairs_hook=_pairs,
                          parse_constant=lambda _: _require(False))
    except (TypeError, RecursionError, OverflowError):
        raise ValueError('Invalid news document') from None


def _text(value, limit):
    _require(type(value) is str and 0 < len(value) <= limit)
    value = value.replace('\u00a0', ' ').strip(' ')
    _require(value and value.isprintable())
    return value


def _headline(code, day, title, vendor, product):
    _require(type(code) is str and KEV_CVE_ID.fullmatch(code))
    _require(type(day) is str and len(day) == 10 and date.fromisoformat(day).isoformat() == day)
    title = _text(title, 200)
    return dict(id=code, day=day, publisher='CISA', title=title, url=KEV_LINK+code, cves=[code],
                vendors=[_text(vendor, 100)], products=[_text(product, 120)],
                techniques=sorted(set(TECHNIQUE.findall(title)))[:8])


def parse_kev(raw):
    """Keep only the latest addition days, deterministic even for identical dates."""
    _require(type(raw) is bytes and 0 < len(raw) <= CATALOG['kev']['cap'])
    doc = _json(raw)
    _require(type(doc) is dict)
    records = doc.get('vulnerabilities')
    edition = doc.get('catalogVersion')
    _require(type(edition) is str and re.fullmatch(r'[A-Za-z0-9._-]{1,64}', edition))
    _require(type(records) is list and type(doc.get('count')) is int and
             1 <= len(records) == doc['count'] <= 40000)
    items = {}
    for record in records:
        _require(type(record) is dict)
        item = _headline(*(record.get(k) for k in ('cveID', 'dateAdded', 'vulnerabilityName',
                                                   'vendorProject', 'product')))
        _require(item['id'] not in items)
        items[item['id']] = item
    ordered = sorted(items.values(), key=lambda r: (r['day'], r['id']), reverse=True)
    return dict(edition=edition, total=len(items), rows=ordered[:MAX_ITEMS])


def _initial():
    return dict(schema=SCHEMA, hours=0, attempt=0, fetched=0, failed=False, generation='',
                edition='', total=0, rows=[], seen=[])


def _load(path):
    _validate_directory_chain(path.parent)
    if not os.path.lexists(path):
        return _initial()
    parent = path.parent.lstat()
    _require(parent.st_uid == os.geteuid() and not parent.st_mode & 0o077)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as handle:
        info = os.fstat(fd)
        _require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == os.geteuid()
                 and not info.st_mode & 0o077 and info.st_size <= CACHE_LIMIT)
        raw = handle.read(CACHE_LIMIT+1)
        _require(len(raw) == info.st_size and os.path.samestat(info, path.lstat()))
    value = _json(raw)
    _require(type(value) is dict and value.keys() == _initial().keys() and value['schema'] == SCHEMA)
    _require(type(value['hours']) is int and value['hours'] in CADENCES and type(value['failed']) is bool)
    _require(all(type(value[k]) is int and 0 <= value[k] <= 253402300799 for k in ('attempt', 'fetched', 'total')))
    _require(value['fetched'] <= value['attempt'] and value['total'] <= 40000)
    rows = value['rows']
    _require(type(rows) is list and len(rows) == min(MAX_ITEMS, value['total']))
    _require(bool(rows) == bool(value['fetched']))
    _require(isinstance(value['generation'], str) and isinstance(value['edition'], str))
    if rows:
        _require(re.fullmatch('[a-f0-9]{32}', value['generation']))
        _require(re.fullmatch(r'[A-Za-z0-9._-]{1,64}', value['edition']))
    else:
        _require(value['generation'] == value['edition'] == '')
    seen = value['seen']
    _require(type(seen) is list and len(seen) <= MAX_ITEMS and
             all(isinstance(s, str) and KEV_CVE_ID.fullmatch(s) for s in seen))
    _require(len(set(seen)) == len(seen))
    ids = set()
    for row in rows:
        _require(type(row) is dict and type(row.get('products')) is list and len(row['products']) == 1
                 and type(row.get('vendors')) is list and len(row['vendors']) == 1)
        expected = _headline(row.get('id'), row.get('day'), row.get('title'), row['vendors'][0], row['products'][0])
        _require(row == expected and row['id'] not in ids)
        ids.add(row['id'])
    _require(rows == sorted(rows, key=lambda r: (r['day'], r['id']), reverse=True))
    return value


def read_items(home=None):
    """Offline bridge for explicit metadata indexing. No setup, downloads or database writes."""
    execution_boundary.require_effects_allowed()
    root = Path.home() if home is None else Path(home)
    data = _load(root / '.local/share/megalodon/knowledge/news.json')
    # Indexers receive no unlabeled stale fallback after an interrupted check.
    _require(not data['failed'])
    return data['rows']


def package_names(text):
    """Exact installed binary and source names only. Never interpret version constraints."""
    names = set()
    _require(0 < len(text) <= 16 * 1024**2 and '\0' not in text and text.count('\n\n') < 50000)
    for stanza in text.split('\n\n'):
        fields = {}
        for line in stanza.splitlines():
            key, sep, value = line.partition(': ')
            if sep and key in ('Package', 'Status', 'Source'):
                _require(key not in fields)
                fields[key] = value
        if fields.get('Status') not in ('install ok installed', 'hold ok installed'):
            continue
        package = fields.get('Package', '')
        source = fields.get('Source', package).split(' ', 1)[0]
        _require(PACKAGE.fullmatch(package) and PACKAGE.fullmatch(source))
        names.update((package, source))
    _require(names)
    return names


def compare(rows, home):
    """An explicit local check returns only matches, never the installed list."""
    from . import epss
    from .binary_integrity import _read_small

    result = dict(matches=None, epss=None)
    try:
        names = package_names(_read_small('/var/lib/dpkg/status'))
        result['matches'] = [r['id'] for r in rows if r['products'][0].lower() in names]
    except (ValueError, OSError):
        pass
    try:
        data = epss.lookup([r['id'] for r in rows], folder=home / '.local/share/megalodon/epss')
        result['epss'] = dict(date=data['edition']['score_date'], model=data['edition']['model_version'],
                              attribution=epss.ATTRIBUTION, gaps=data['gaps'],
                              scores={r['cve']: r['epss'] for r in data['scores']})
    except (ValueError, OSError):
        pass
    return result


class NewsDesk:
    def __init__(self, library):
        self.library = library
        self.path = library.root / 'news.json'
        self.lock = RLock()
        self.worker = None
        self.busy = False
        self.failed = False

    def _save(self, data):
        raw = json.dumps(data, ensure_ascii=False, allow_nan=False).encode('utf-8')
        _require(len(raw) <= CACHE_LIMIT)
        _owned_directory(self.path.parent, private=True)
        _atomic_write(self.path, raw, 0o600)

    def snapshot(self):
        with self.lock:
            data = _load(self.path)
            seen = set(data.pop('seen'))
            now = int(self.library.clock())
            return dict(data, busy=self.busy, failed=self.failed or data['failed'],
                        fresh_ids=[r['id'] for r in data['rows'] if r['id'] not in seen] if seen else None,
                        retry_in=max(0, data['attempt'] + MINIMUM - now) if data['attempt'] else 0,
                        clock_error=data['attempt'] > now)

    def action(self, body):
        execution_boundary.require_effects_allowed()
        with self.lock:
            _require(not self.busy and not self.library.stop.is_set())
            data = _load(self.path)
            if set(body) == {'action', 'hours'} and body['action'] == 'news-schedule':
                _require(type(body['hours']) is int and body['hours'] in CADENCES)
                data['hours'] = body['hours']
                self._save(data)
            elif set(body) == {'action', 'generation'} and body['action'] in ('news-seen', 'news-match'):
                _require(data['rows'] and body['generation'] == data['generation'])
                if body['action'] == 'news-match':
                    return dict(generation=data['generation'], **compare(data['rows'], self.library.root.parents[3]))
                data['seen'] = [r['id'] for r in data['rows']]
                self._save(data)
            elif body == {'action': 'news-check'}:
                self._start(data)
            else:
                raise ValueError('Unknown news action')
            return self.snapshot()

    def tick(self):
        if self.busy or self.library.stop.is_set() or not os.path.lexists(self.path):
            return
        with self.lock:
            data = _load(self.path)
            if data['hours'] and self.library.clock() >= data['attempt'] + data['hours'] * 3600:
                self._start(data)

    def _start(self, data):
        execution_boundary.require_effects_allowed()
        now = int(self.library.clock())
        _require(not self.busy and not self.library.stop.is_set() and now > 0 and
                 (not data['attempt'] or now >= data['attempt'] + MINIMUM))
        # Persist the attempt first. A failed download or restart must not hammer a supplier.
        self._save(dict(data, attempt=now, failed=True))
        self.busy = True
        self.worker = Thread(target=self._update, daemon=True, name='megalodon-news')
        try:
            self.worker.start()
        except RuntimeError:
            self.busy = False
            raise ValueError('Cannot start news check') from None

    def _update(self):
        lib = self.library
        updated = None
        try:
            execution_boundary.require_effects_allowed()
            policy = CATALOG['kev']
            license_raw, _ = lib.downloader(policy['terms'], 256*1024, None, stop=lib.stop)
            _require(license_identity('kev', license_raw) == lib.seed['sources']['kev']['license_sha256'])
            _require(not lib.stop.is_set())
            raw, _ = lib.downloader(policy['url'], policy['cap'], None, stop=lib.stop)
            updated = parse_kev(raw)
        except Exception:
            # Fixed failure state only. Never record upstream content or diagnostics.
            pass
        finally:
            with self.lock:
                self.failed = True
                try:
                    if updated and not lib.stop.is_set():
                        data = _load(self.path)
                        self._save(dict(data, **updated, generation=token_hex(16),
                                        fetched=data['attempt'], failed=False))
                        self.failed = False
                except (ValueError, OSError):
                    pass
                finally:
                    self.busy = False
