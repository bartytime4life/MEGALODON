"""Owner-requested public headline cache. No URLs, paths or tools from requests."""
from __future__ import annotations

from datetime import date, datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from hashlib import sha256
import json
import os
from pathlib import Path
import re
from secrets import token_hex
import stat
from threading import RLock, Thread
from urllib.parse import urlsplit
from xml.etree import ElementTree

from . import execution_boundary
from .knowledge_sources import HEADLINE_FEEDS, KEV_CVE_ID, LICENSE_URLS, SOURCES, bounded_json, license_identity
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
    'ncsc': dict(license='OGL-3.0', cap=1048576, cadence=CADENCES, mode='worker', url=HEADLINE_FEEDS['ncsc'],
                 terms='https://www.ncsc.gov.uk/section/about-this-website/terms-and-conditions'),
    'certeu': dict(license='CC-BY-4.0', cap=1048576, cadence=CADENCES, mode='worker', url=HEADLINE_FEEDS['certeu'],
                   terms='https://cert.europa.eu/legal-notice'),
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
# Headline feeds keep the publisher's title, link, day and the CVE IDs named in the item.
# Descriptions are read for IDs only and never stored. Attribution travels with every row.
FEEDS = {
    'ncsc': dict(publisher='NCSC UK', host='www.ncsc.gov.uk',
                 notice='Contains public sector information licensed under the Open Government Licence v3.0.',
                 licence_url='https://www.nationalarchives.gov.uk/doc/open-government-licence/version/3/'),
    'certeu': dict(publisher='CERT-EU', host='cert.europa.eu',
                   notice='© European Union, CERT-EU. Titles unchanged; CVE IDs extracted by MEGALODON. CC BY 4.0.',
                   licence_url='https://creativecommons.org/licenses/by/4.0/'),
}
HEADLINES_SCHEMA = 'megalodon-headlines-v1'
FEED_ROWS = 50
FEED_ITEMS = 200
FEED_CVES = 8
CVE_WORD = re.compile(r'(?<![A-Za-z0-9-])CVE-[0-9]{4}-[0-9]{4,8}(?![0-9])')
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


# CISA's own catalog carries typographic spaces, such as U+202F in "Commerce and Magento".
SPACES = re.compile('[\u00a0\u2000-\u200a\u202f\u205f\u3000]')
# CERT-EU writes its zone as a name, which the standard parser reads as no zone at all.
EURO_ZONES = {'CET': '+0100', 'CEST': '+0200'}


def _text(value, limit):
    _require(type(value) is str and 0 < len(value) <= limit)
    value = SPACES.sub(' ', value).strip(' ')
    _require(value and value.isprintable())
    return value


def _headline(code, day, title, vendor, product):
    _require(type(code) is str and KEV_CVE_ID.fullmatch(code))
    _require(type(day) is str and len(day) == 10 and date.fromisoformat(day).isoformat() == day)
    title = _text(title, 200)
    return dict(id=code, day=day, publisher='CISA', title=title, url=KEV_LINK+code, cves=[code],
                vendors=[_text(vendor, 100)], products=[_text(product, 240)],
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


def _feed_link(key, value):
    _require(type(value) is str and 0 < len(value) <= 300 and value.isprintable() and value == value.strip())
    part = urlsplit(value)
    _require(part.scheme == 'https' and part.netloc == FEEDS[key]['host'] and part.path.startswith('/')
             and not part.query and not part.fragment and ' ' not in value)
    return value


def _feed_row(key, title, link, day, cves):
    link = _feed_link(key, link)
    _require(type(day) is str and len(day) == 10 and date.fromisoformat(day).isoformat() == day)
    _require(type(cves) is list and len(cves) <= FEED_CVES and len(set(cves)) == len(cves) and
             all(type(c) is str and KEV_CVE_ID.fullmatch(c) for c in cves) and cves == sorted(cves))
    return dict(id=key + ':' + sha256(link.encode()).hexdigest()[:16], source=key,
                publisher=FEEDS[key]['publisher'], day=day, title=_text(title, 200), url=link, cves=cves)


def parse_feed(key, raw, *, now=None):
    """One publisher RSS 2.0 document. No DTDs, entities, foreign links or stored descriptions."""
    _require(key in FEEDS and type(raw) is bytes and 0 < len(raw) <= CATALOG[key]['cap'])
    text = raw.decode('utf-8')
    _require('\0' not in text and '<!DOCTYPE' not in text.upper() and '<!ENTITY' not in text.upper())
    try:
        root = ElementTree.fromstring(text)
    except ElementTree.ParseError:
        raise ValueError('Invalid headline feed') from None
    channels = root.findall('channel')
    _require(root.tag == 'rss' and root.get('version') == '2.0' and len(channels) == 1)
    items = channels[0].findall('item')
    _require(len(items) <= FEED_ITEMS)
    latest = (now or datetime.now(timezone.utc)) + timedelta(days=1)
    rows, skipped = {}, 0
    for item in items:
        try:
            fields = {}
            for name in ('title', 'link', 'pubDate', 'description'):
                found = item.findall(name)
                _require(len(found) <= 1)
                fields[name] = ''.join(found[0].itertext()) if found else ''
            _require(len(fields['description']) <= 64 * 1024)
            written, _, zone = fields['pubDate'].strip().rpartition(' ')
            stamp = parsedate_to_datetime(f'{written} {EURO_ZONES.get(zone, zone)}')
            _require(stamp.tzinfo is not None and stamp <= latest)
            cves = sorted(set(CVE_WORD.findall(fields['title'] + ' ' + fields['description'])))[:FEED_CVES]
            row = _feed_row(key, fields['title'].strip(), fields['link'].strip(),
                            stamp.astimezone(timezone.utc).date().isoformat(), cves)
        except (ValueError, TypeError, IndexError, OverflowError):
            skipped += 1
            continue
        if row['id'] in rows:
            skipped += 1
            continue
        rows[row['id']] = row
    ordered = sorted(rows.values(), key=lambda r: (r['day'], r['id']), reverse=True)
    _require(ordered or not items)
    return dict(rows=ordered[:FEED_ROWS], skipped=skipped)


def _feeds_initial():
    return dict(schema=HEADLINES_SCHEMA,
                sources={key: dict(fetched=0, failed=False, skipped=0, rows=[]) for key in FEEDS})


def _load_feeds(path):
    _validate_directory_chain(path.parent)
    if not os.path.lexists(path):
        return _feeds_initial()
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as handle:
        info = os.fstat(fd)
        _require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == os.geteuid()
                 and not info.st_mode & 0o077 and info.st_size <= CACHE_LIMIT)
        raw = handle.read(CACHE_LIMIT + 1)
        _require(len(raw) == info.st_size and os.path.samestat(info, path.lstat()))
    value = _json(raw)
    _require(type(value) is dict and value.keys() == {'schema', 'sources'} and value['schema'] == HEADLINES_SCHEMA)
    _require(type(value['sources']) is dict and value['sources'].keys() == FEEDS.keys())
    for key, source in value['sources'].items():
        _require(type(source) is dict and source.keys() == {'fetched', 'failed', 'skipped', 'rows'})
        _require(type(source['fetched']) is int and 0 <= source['fetched'] <= 253402300799 and
                 type(source['failed']) is bool and type(source['skipped']) is int and 0 <= source['skipped'] <= FEED_ITEMS)
        rows = source['rows']
        _require(type(rows) is list and len(rows) <= FEED_ROWS and (source['fetched'] or not rows))
        for row in rows:
            _require(type(row) is dict and row == _feed_row(key, row.get('title'), row.get('url'), row.get('day'),
                                                             row.get('cves')))
        _require(len({r['id'] for r in rows}) == len(rows) and
                 rows == sorted(rows, key=lambda r: (r['day'], r['id']), reverse=True))
    return value


def headlines(value):
    """Newest rows across publishers, each with its source's attribution and freshness."""
    rows = sorted((r for s in value['sources'].values() for r in s['rows']),
                  key=lambda r: (r['day'], r['id']), reverse=True)[:MAX_ITEMS]
    sources = {key: dict(publisher=FEEDS[key]['publisher'], notice=FEEDS[key]['notice'],
                         licence=FEEDS[key]['licence_url'], terms=CATALOG[key]['terms'],
                         fetched=s['fetched'], failed=s['failed'], skipped=s['skipped'], count=len(s['rows']))
               for key, s in value['sources'].items()}
    return dict(rows=rows, sources=sources)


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
        self.feeds_path = library.root / 'headlines.json'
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
            try:
                feeds = headlines(_load_feeds(self.feeds_path))
            except (ValueError, OSError):
                feeds = None
            return dict(data, busy=self.busy, failed=self.failed or data['failed'], headlines=feeds,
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
        feeds = {}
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
        # Each publisher succeeds or fails on its own; a KEV failure does not hide headlines.
        for key in FEEDS:
            if lib.stop.is_set():
                break
            try:
                execution_boundary.require_effects_allowed()
                raw, _ = lib.downloader(CATALOG[key]['url'], CATALOG[key]['cap'], None, stop=lib.stop)
                feeds[key] = parse_feed(key, raw)
            except Exception:
                feeds[key] = None
        with self.lock:
            try:
                if feeds and not lib.stop.is_set():
                    try:
                        stored = _load_feeds(self.feeds_path)
                    except (ValueError, OSError):
                        stored = _feeds_initial()
                    stamp = self._attempt()
                    for key, result in feeds.items():
                        source = stored['sources'][key]
                        if result is None:
                            source['failed'] = True
                        else:
                            stored['sources'][key] = dict(fetched=stamp, failed=False, **result)
                    raw = json.dumps(stored, ensure_ascii=False, allow_nan=False).encode('utf-8')
                    _require(len(raw) <= CACHE_LIMIT)
                    _owned_directory(self.feeds_path.parent, private=True)
                    _atomic_write(self.feeds_path, raw, 0o600)
            except Exception:
                # A damaged or unwritable headline cache never blocks the KEV result.
                pass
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

    def _attempt(self):
        try:
            return _load(self.path)['attempt']
        except (ValueError, OSError):
            return int(self.library.clock())
