"""MISP warninglists: known-benign values that keep threat feeds from raising false alarms.

A threat feed sometimes lists a value that is almost never malicious on its own: a public DNS resolver such as
8.8.8.8, a private or documentation address, a very popular site, a CDN edge range or a URL shortener. Matching
on such a value raises IOC_MATCH for ordinary traffic. The MISP project publishes curated lists of these values,
the warninglists (https://github.com/MISP/misp-warninglists, CC0 1.0), and MISP itself checks every indicator
against them.

`megalodon feeds warninglists update` fetches the chosen lists from that repository through the knowledge
library's fixed, allowlisted download worker and keeps a checked copy beside the feed state (mode 600). Each
`megalodon feeds refresh` then checks every *feed* indicator against the kept lists; the operator's own base list
is never filtered. A hit is dropped (``warninglist_action = "drop"``, the default) or kept with a
``warninglist:<name>`` label (``"label"``). Lists already kept are refreshed by `feeds refresh` once they are a
week old; a list that was never fetched is reported, not fetched, so nothing new is downloaded without the
operator asking.

Only ``cidr``, ``hostname`` and ``string`` lists are read, and only from a closed set of list names. Nothing in a
list is evaluated as a pattern. A popular-domain entry such as ``pages.dev`` never covers a name registered
under it (``evil.pages.dev``): a parent entry covers a subdomain only inside the same registrable domain, by the
packaged Public Suffix List. A warninglist hit means "this value is common", not "this value is safe".
"""
from __future__ import annotations

from bisect import bisect_right
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
from pathlib import Path
import re

from .knowledge_sources import WARNINGLIST_NAMES, WARNINGLIST_URL, bounded_json

SCHEMA = 'megalodon-warninglist-v1'
ATTRIBUTION = 'MISP warninglists (https://github.com/MISP/misp-warninglists), CC0 1.0'
# Small, defender-relevant lists. Larger ones (cloud provider ranges, top 10,000 Cisco names) may be chosen.
DEFAULT = ('public-dns-v4', 'public-dns-v6', 'rfc1918', 'rfc5735', 'rfc6598', 'rfc3849', 'rfc6761',
           'multicast', 'cloudflare', 'fastly', 'akamai', 'google', 'tranco10k', 'url-shortener')
ACTIONS = ('drop', 'label')
# Special-use names (RFC 6761: test, example, invalid, localhost, private reverse zones): every name below an entry
# is covered, because no one can register one there.
SUFFIX_LISTS = frozenset({'rfc6761'})
TYPES = ('cidr', 'hostname', 'string')
MAX_LISTS = 16
MAX_LIST_BYTES = 4 * 1024 * 1024
MAX_ENTRIES = 200_000
MAX_VALUE_CHARS = 253
REFRESH_DAYS = 7
FOLDER = 'warninglists'
_NAME = re.compile(r'[a-z0-9][a-z0-9_-]{0,63}')
_HOST = re.compile(r'\.?(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)*[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?')


class WarninglistError(ValueError):
    pass


def check_names(names):
    """A tuple of approved list names, in order, without duplicates."""
    if type(names) not in (list, tuple) or not all(type(n) is str for n in names):
        raise WarninglistError('feeds.warninglists must be a list of warninglist names')
    if len(names) > MAX_LISTS or len(set(names)) != len(names):
        raise WarninglistError(f'feeds.warninglists takes at most {MAX_LISTS} distinct names')
    unknown = [n for n in names if n not in WARNINGLIST_NAMES]
    if unknown:
        raise WarninglistError('unsupported warninglist: ' + ', '.join(sorted(unknown)[:4])
                               + ' (supported: ' + ', '.join(WARNINGLIST_NAMES) + ')')
    return tuple(names)


def _now():
    return datetime.now(timezone.utc)


def _iso(moment):
    return moment.strftime('%Y-%m-%dT%H:%M:%SZ')


def _age_days(stamp, now):
    try:
        then = datetime.strptime(stamp, '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None
    age = (now - then).total_seconds() / 86400
    return age if age >= 0 else None


def _host(value):
    value = value.strip().lower().rstrip('.')
    if value.startswith('*.'):
        value = value[1:]                  # "*.example.com" in some lists means the same as ".example.com"
    return value if 0 < len(value) <= MAX_VALUE_CHARS and _HOST.fullmatch(value) else None


def parse(name, raw):
    """A checked, normalized copy of one downloaded list.json, or WarninglistError."""
    if name not in WARNINGLIST_NAMES:
        raise WarninglistError('unsupported warninglist')
    if type(raw) is not bytes or not raw or len(raw) > MAX_LIST_BYTES:
        raise WarninglistError(f'warninglist {name} is empty or larger than {MAX_LIST_BYTES} bytes')
    try:
        data = bounded_json(raw)
    except (ValueError, RecursionError):
        raise WarninglistError(f'warninglist {name} is not bounded UTF-8 JSON') from None
    if type(data) is not dict:
        raise WarninglistError(f'warninglist {name} is not a JSON object')
    kind, version, values, title = data.get('type'), data.get('version'), data.get('list'), data.get('name')
    if kind not in TYPES:
        raise WarninglistError(f'warninglist {name} has type {str(kind)[:20]!r}; only cidr, hostname and string '
                               'lists are read')
    if type(version) is not int or not 0 <= version <= 99_999_999:
        raise WarninglistError(f'warninglist {name} has no numeric version')
    if type(values) is not list or not values or len(values) > MAX_ENTRIES:
        raise WarninglistError(f'warninglist {name} must list 1-{MAX_ENTRIES} values')
    if type(title) is not str:
        title = name
    entries, invalid = set(), 0
    for value in values:
        if type(value) is not str or len(value) > MAX_VALUE_CHARS + 2:
            invalid += 1
            continue
        if kind == 'cidr':
            try:
                network = ipaddress.ip_network(value.strip(), strict=False)
            except ValueError:
                invalid += 1
                continue
            entries.add(network.with_prefixlen)
            continue
        host = _host(value)
        if host is None:
            # A "string" list may hold plain addresses too; anything else (hashes, words) never matches a feed.
            try:
                entries.add(str(ipaddress.ip_address(value.strip())))
            except ValueError:
                invalid += 1
            continue
        entries.add(host)
    if not entries:
        raise WarninglistError(f'warninglist {name} has no usable value')
    return dict(schema=SCHEMA, name=name, title=''.join(c for c in title if c.isprintable())[:160], type=kind,
                version=version, entries=sorted(entries), invalid=invalid, sha256=hashlib.sha256(raw).hexdigest())


def _folder(state_dir):
    from .threat_feeds import _private_dir
    return _private_dir(Path(state_dir).expanduser() / FOLDER)


def _read(folder, name):
    try:
        data = json.loads((folder / f'{name}.json').read_text(encoding='utf-8'))
    except (OSError, ValueError, RecursionError):
        return None
    if (type(data) is not dict or data.get('schema') != SCHEMA or data.get('name') != name
            or data.get('type') not in TYPES or type(data.get('entries')) is not list
            or not all(type(v) is str for v in data['entries'])):
        return None
    return data


def _keep(folder, data, *, origin, now):
    from .threat_feeds import _write_atomic
    record = dict(data, fetched_at=_iso(now), origin=origin)
    _write_atomic(folder / f'{data["name"]}.json', json.dumps(record, sort_keys=True).encode('utf-8'))
    return record


def _summary(data, now):
    age = _age_days(data.get('fetched_at'), now)
    return dict(name=data['name'], title=data.get('title'), type=data['type'], version=data.get('version'),
                entries=len(data['entries']), fetched_at=data.get('fetched_at'),
                age_days=None if age is None else round(age, 1), stale=age is None or age > REFRESH_DAYS)


def update(names, state_dir, *, fetch=None, only_kept_older_than_days=None, now=None):
    """Fetch the chosen lists through the fixed download worker. A failure keeps the last good copy.

    With ``only_kept_older_than_days``, only lists already kept here and at least that old are fetched again.
    """
    if fetch is None:
        from .knowledge_sources import fetch
    now = now or _now()
    folder = _folder(state_dir)
    result = dict(lists={}, attribution=ATTRIBUTION)
    for name in check_names(names):
        kept = _read(folder, name)
        if only_kept_older_than_days is not None:
            age = _age_days(kept.get('fetched_at'), now) if kept else None
            if kept is None:
                result['lists'][name] = dict(status='not_kept')
                continue
            if age is not None and age < only_kept_older_than_days:
                result['lists'][name] = dict(status='recent', **_summary(kept, now))
                continue
        url = WARNINGLIST_URL.format(name)
        try:
            raw, _tag = fetch(url, MAX_LIST_BYTES)
            if raw is None:
                raise WarninglistError('the server answered with no list')
            data = parse(name, raw)
            record = _keep(folder, data, origin=dict(kind='download', url=url), now=now)
            result['lists'][name] = dict(status='updated', invalid=data['invalid'], **_summary(record, now))
        except (WarninglistError, ValueError, OSError) as exc:
            reason = str(exc) if isinstance(exc, WarninglistError) else 'download failed'
            item = dict(status='failed', error=reason[:200])
            if kept:
                item.update(_summary(kept, now))
            result['lists'][name] = item
    return result


def status(names, state_dir, *, now=None):
    now = now or _now()
    folder = Path(state_dir).expanduser() / FOLDER
    lists = {}
    for name in check_names(names):
        kept = _read(folder, name) if folder.is_dir() else None
        lists[name] = _summary(kept, now) if kept else dict(name=name, kept=False, stale=True)
    return dict(lists=lists, attribution=ATTRIBUTION)


class Matcher:
    """Kept lists, looked up by address range, exact value, or parent name inside one registrable domain."""

    def __init__(self, lists):
        self.lists = []                                  # (name, version)
        self._ranges = []                                # per list: {version: (starts, ends)}
        self._exact = []                                 # per list: set of exact names and addresses
        self._parents = []                               # per list: names that also cover their subdomains
        self._suffixes = []                              # per list: ".name" entries, subdomains only
        for data in lists:
            ranges, exact, parents, suffixes = {4: [], 6: []}, set(), set(), set()
            for value in data['entries']:
                if data['type'] == 'cidr' or ((value[:1].isdigit() or ':' in value) and '/' in value):
                    try:
                        network = ipaddress.ip_network(value, strict=False)
                    except ValueError:
                        continue
                    ranges[network.version].append((int(network.network_address), int(network.broadcast_address)))
                elif value.startswith('.'):
                    suffixes.add(value[1:])
                elif data['name'] in SUFFIX_LISTS:
                    exact.add(value)
                    suffixes.add(value)
                else:
                    exact.add(value)
                    if data['type'] == 'hostname':
                        parents.add(value)
            merged = {}
            for version, spans in ranges.items():
                spans.sort()
                starts, ends = [], []
                for start, end in spans:
                    if ends and start <= ends[-1] + 1:
                        ends[-1] = max(ends[-1], end)
                    else:
                        starts.append(start)
                        ends.append(end)
                merged[version] = (starts, ends)
            self.lists.append((data['name'], data.get('version')))
            self._ranges.append(merged)
            self._exact.append(exact)
            self._parents.append(parents)
            self._suffixes.append(suffixes)

    def __bool__(self):
        return bool(self.lists)

    def match(self, indicator):
        """The first list name that covers this feed indicator, or None."""
        if isinstance(indicator, tuple) and indicator[0] == 'flow':
            # A flow: indicator is covered when its address is: the port does not make a resolver less common.
            return self.match(ipaddress.ip_network(indicator[1].split(',', 1)[0]))
        if isinstance(indicator, tuple):
            return None                                   # JA3 fingerprints: no list covers them
        if isinstance(indicator, str):
            return self._match_name(indicator.lower().rstrip('.'))
        first, last = int(indicator.network_address), int(indicator.broadcast_address)
        for (name, _), merged, exact in zip(self.lists, self._ranges, self._exact, strict=True):
            starts, ends = merged[indicator.version]
            at = bisect_right(starts, first) - 1
            if at >= 0 and ends[at] >= last:
                return name
            if indicator.num_addresses == 1 and str(indicator.network_address) in exact:
                return name
        return None

    def _match_name(self, name):
        from .public_suffix import PublicSuffixError, registrable_domain
        try:
            base = registrable_domain(name)
        except (PublicSuffixError, ValueError):
            base = None
        labels = name.split('.')
        for (list_name, _), exact, parents, suffixes in zip(self.lists, self._exact, self._parents, self._suffixes, strict=True):
            if name in exact:
                return list_name
            if list_name in SUFFIX_LISTS:
                if any('.'.join(labels[i:]) in suffixes for i in range(1, len(labels))):
                    return list_name
                continue
            if base is None:
                continue
            for i in range(1, len(labels)):
                parent = '.'.join(labels[i:])
                if not (parent == base or parent.endswith('.' + base)):
                    break                                 # past the registrable domain: another owner's name
                if parent in parents or parent in suffixes:
                    return list_name
        return None


def matcher(names, state_dir, *, now=None):
    """(Matcher over the kept lists, report of what was applied and what is missing)."""
    now = now or _now()
    folder = Path(state_dir).expanduser() / FOLDER
    kept, missing = [], []
    for name in check_names(names):
        data = _read(folder, name) if folder.is_dir() else None
        (kept if data else missing).append(data or name)
    report = dict(applied=[_summary(d, now) for d in kept], missing=missing)
    if missing:
        report['hint'] = 'run `megalodon feeds warninglists --update` to fetch the missing lists'
    return Matcher(kept), report
