"""Scheduled refresh of operator-chosen threat feeds into one local watchlist.

``megalodon feeds refresh`` downloads each configured source over HTTPS, using
conditional requests so unchanged feeds cost a 304. It parses the content
strictly as untrusted text: one indicator per line, validated by the watchlist
parser, so broad networks and bare TLDs are refused. It then writes one
owner-private watchlist atomically: the operator's own base list first, then
each feed's indicators labeled ``feed:<name>``. Point
``[threat_detection] watchlist_path`` at that output. The service reads it
when a run or HUD capture starts.

A source that fails (network, HTTP error, oversize, or content that is not
the declared format) keeps its last good copy and is reported stale. A bad
download never empties the watchlist. Nothing is evaluated or executed, and
an indicator is a reason to look, not a verdict.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import stat
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

from . import feed_lifetimes
from .alerts import AlertConfigError, check_url, read_secret
from .misp_feed import MispFeedError
from .validation import ValidationError, parse_ja3
from .warninglists import ACTIONS as WARNINGLIST_ACTIONS, DEFAULT as DEFAULT_WARNINGLISTS
from .warninglists import check_names as check_warninglists
from .watchlist import (MAX_INDICATORS, MAX_WATCHLIST_BYTES, _label, _read_private, parse_domain,
                        parse_indicator, parse_lines, render, watchlist_lines, write_private)

SCHEMA = 'megalodon-feed-state-v1'
FORMATS = ('ip', 'domain', 'hosts', 'ja3', 'misp')
NAME = re.compile(r'[a-z0-9][a-z0-9_-]{0,31}')
HEADER = re.compile(r'[A-Za-z0-9-]{1,40}')
# Headers the client sets itself; a secret under one of these would be overwritten or forwarded.
RESERVED_HEADERS = frozenset({'accept', 'accept-encoding', 'connection', 'content-length', 'content-type', 'host',
                              'if-modified-since', 'if-none-match', 'transfer-encoding', 'user-agent'})
MAX_SOURCES = 16
MAX_FEED_BYTES = 16 * 1024 * 1024
MAX_LINE_CHARS = 512
TIMEOUT_SECONDS = 20
MAX_REDIRECTS = 3
DEFAULT_OUTPUT = '~/.config/megalodon/feeds.watchlist'
DEFAULT_STATE = '~/.local/state/megalodon/feeds'
_HOSTS_SINKS = frozenset({'0.0.0.0', '127.0.0.1', '::', '::1'})
_HOSTS_SKIP = frozenset({'localhost', 'localhost.localdomain', 'local', 'broadcasthost', 'ip6-localhost',
                         'ip6-loopback', '0.0.0.0'})


class FeedError(ValueError):
    pass


@dataclass(frozen=True)
class FeedSource:
    name: str
    url: str
    format: str = 'ip'
    max_entries: int = 50000
    header_name: str = ''
    token_file: str = ''
    # Decay of a copy that is not renewed (MISP decaying models, polynomial formula; CC0 numbers from the NIDS
    # simple model: 120 days, speed 2, threshold 30, base score 80). 0 days: no decay.
    lifetime_days: int = 0
    decay_speed: float = 2.0
    decay_threshold: int = 30
    base_score: int = 80

    def __post_init__(self):
        if type(self.name) is not str or not NAME.fullmatch(self.name):
            raise FeedError('feed source names use a-z, 0-9, dash or underscore (max 32)')
        if self.format not in FORMATS:
            raise FeedError(f'feed {self.name}: format must be one of {", ".join(FORMATS)}')
        if type(self.url) is not str or len(self.url) > 2048:
            raise FeedError(f'feed {self.name}: url must be text')
        try:
            check_url(self.url, self.name)
        except AlertConfigError as exc:
            raise FeedError(str(exc).replace('alert destination', 'feed')) from None
        if type(self.max_entries) is not int or not 1 <= self.max_entries <= MAX_INDICATORS:
            raise FeedError(f'feed {self.name}: max_entries must be 1-{MAX_INDICATORS}')
        if bool(self.header_name) != bool(self.token_file):
            raise FeedError(f'feed {self.name}: header_name and token_file go together')
        if self.header_name and (not HEADER.fullmatch(self.header_name)
                                 or self.header_name.lower() in RESERVED_HEADERS):
            raise FeedError(f'feed {self.name}: header_name must be an HTTP header name the client does not set itself')
        if type(self.lifetime_days) is not int or not 0 <= self.lifetime_days <= 3650:
            raise FeedError(f'feed {self.name}: lifetime_days must be 0-3650 (0: no decay)')
        if type(self.decay_speed) not in (int, float) or not 0.1 <= self.decay_speed <= 10:
            raise FeedError(f'feed {self.name}: decay_speed must be 0.1-10')
        if type(self.base_score) is not int or not 1 <= self.base_score <= 100:
            raise FeedError(f'feed {self.name}: base_score must be 1-100')
        if type(self.decay_threshold) is not int or not 0 <= self.decay_threshold < self.base_score:
            raise FeedError(f'feed {self.name}: decay_threshold must be 0 or more and below base_score')


@dataclass(frozen=True)
class FeedSettings:
    output: str = DEFAULT_OUTPUT
    base: str = ''
    state_dir: str = DEFAULT_STATE
    stale_hours: int = 48
    sources: tuple[FeedSource, ...] = field(default_factory=tuple)
    # MISP warninglists checked against feed indicators (megalodon/warninglists.py); applied only once kept.
    warninglists: tuple[str, ...] = DEFAULT_WARNINGLISTS
    warninglist_action: str = 'drop'

    def __post_init__(self):
        for name in ('output', 'base', 'state_dir'):
            if type(getattr(self, name)) is not str or len(getattr(self, name)) > 1024:
                raise FeedError(f'feeds.{name} must be a path')
        if not self.output or not self.state_dir:
            raise FeedError('feeds.output and feeds.state_dir must not be empty')
        if type(self.stale_hours) is not int or not 1 <= self.stale_hours <= 8760:
            raise FeedError('feeds.stale_hours must be 1-8760')
        if len(self.sources) > MAX_SOURCES:
            raise FeedError(f'feeds allows at most {MAX_SOURCES} sources')
        names = [s.name for s in self.sources]
        if len(set(names)) != len(names):
            raise FeedError('feed source names must be unique')
        try:
            object.__setattr__(self, 'warninglists', check_warninglists(self.warninglists))
        except ValueError as exc:
            raise FeedError(str(exc)) from None
        if self.warninglist_action not in WARNINGLIST_ACTIONS:
            raise FeedError('feeds.warninglist_action must be "drop" or "label"')


INT_FIELDS = frozenset({'max_entries', 'lifetime_days', 'decay_threshold', 'base_score'})
SETTINGS = frozenset({'output', 'base', 'state_dir', 'stale_hours', 'source', 'warninglists',
                      'warninglist_action'})


def parse_settings(raw):
    """Typed [feeds] table; unknown keys refuse rather than being ignored."""
    if type(raw) is not dict:
        raise FeedError('feeds must be a TOML table')
    if set(raw) - SETTINGS:
        raise FeedError('feeds contains unsupported settings: ' + ', '.join(sorted(set(raw) - SETTINGS)))
    items = raw.get('source', [])
    if type(items) is not list or not all(type(item) is dict for item in items):
        raise FeedError('feeds.source must be an array of tables ([[feeds.source]])')
    allowed = set(FeedSource.__dataclass_fields__)
    sources = []
    for item in items:
        if set(item) - allowed:
            raise FeedError('feeds.source contains unsupported settings: ' + ', '.join(sorted(set(item) - allowed)))
        for key, value in item.items():
            if key == 'decay_speed':
                if type(value) not in (int, float):
                    raise FeedError(f'feeds.source.{key} has the wrong type')
            elif (key in INT_FIELDS) != (type(value) is int):
                raise FeedError(f'feeds.source.{key} has the wrong type')
        if 'url' not in item or 'name' not in item:
            raise FeedError('each [[feeds.source]] needs a name and a url')
        sources.append(FeedSource(**item))
    values = {k: raw[k] for k in ('output', 'base', 'state_dir', 'stale_hours', 'warninglist_action') if k in raw}
    if 'warninglists' in raw:
        if type(raw['warninglists']) is not list:
            raise FeedError('feeds.warninglists must be a list of warninglist names')
        values['warninglists'] = tuple(raw['warninglists'])
    return FeedSettings(sources=tuple(sources), **values)


# ---------------------------------------------------------------- parsing

def _first_token(line):
    text = line.split('#', 1)[0].split(';', 1)[0].strip()
    return text.split()[0].split(',')[0] if text else ''


def parse_feed(text, fmt):
    """(indicators, invalid line count) from untrusted feed text in one format."""
    found, invalid = [], 0
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line[0] in '#;!/' or line.lower().startswith(('ja3_md5', 'ip,', 'domain,')):
            continue
        if len(line) > MAX_LINE_CHARS:
            invalid += 1
            continue
        try:
            if fmt == 'ip':
                value = parse_indicator(_first_token(line))
            elif fmt == 'domain':
                value = parse_domain(_first_token(line))
            elif fmt == 'hosts':
                parts = line.split('#', 1)[0].split()
                if len(parts) == 1:
                    names = parts
                elif len(parts) >= 2 and parts[0] in _HOSTS_SINKS:
                    names = parts[1:]             # hosts(5): the address, then every name it gives that address
                else:
                    raise ValidationError('not a hosts-file line')
                for name in names:
                    if name.lower() in _HOSTS_SKIP:
                        continue
                    try:
                        found.append(parse_domain(name))
                    except (ValidationError, ValueError):
                        invalid += 1
                continue
            else:
                value = ('ja3', parse_ja3(_first_token(line)))
        except (ValidationError, ValueError, IndexError):
            invalid += 1
            continue
        found.append(value)
    return found, invalid


def _key(indicator):
    if isinstance(indicator, tuple):
        return f'{indicator[0]}:{indicator[1]}'
    if isinstance(indicator, str):
        return indicator
    return indicator.with_prefixlen if indicator.num_addresses > 1 else str(indicator.network_address)


# ---------------------------------------------------------------- fetching

class _Redirect(urllib.request.HTTPRedirectHandler):
    max_redirections = MAX_REDIRECTS

    def http_error_302(self, request, fp, code, msg, headers):
        # urllib reads the address a reply redirects to before redirect_request sees it. One it cannot read (such
        # as http://[) raised a ValueError, which stopped the refresh of this feed and of every feed after it.
        try:
            urllib.parse.urljoin(request.full_url, headers.get('location') or headers.get('uri') or '')
        except ValueError:
            fp.close()
            raise FeedError('the reply redirected to an address that cannot be read') from None
        return super().http_error_302(request, fp, code, msg, headers)

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302

    def redirect_request(self, request, fp, code, msg, headers, newurl):
        # Follow only to HTTPS (or to a private literal over HTTP); never send the token on.
        check_url(newurl, 'redirect')
        new = super().redirect_request(request, fp, code, msg, headers, newurl)
        if new is not None:
            for name in list(new.headers):
                if name.lower() not in ('user-agent', 'accept'):
                    del new.headers[name]
        return new


def fetch(source, previous=None, *, timeout=TIMEOUT_SECONDS):
    """(status, body bytes or None, etag, last_modified); 304 returns body None."""
    headers = {'User-Agent': 'MEGALODON-feeds/1', 'Accept': 'text/plain, text/csv, */*'}
    if previous:
        if previous.get('etag'):
            headers['If-None-Match'] = previous['etag']
        if previous.get('last_modified'):
            headers['If-Modified-Since'] = previous['last_modified']
    request = urllib.request.Request(source.url, headers=headers)
    if source.token_file:
        # Unredirected: urllib never copies these onto a redirect, whatever the header name.
        request.add_unredirected_header(source.header_name.capitalize(),
                                        read_secret(source.token_file, 'feed token file'))
    opener = urllib.request.build_opener(_Redirect())
    try:
        with opener.open(request, timeout=timeout) as response:
            if response.headers.get('Content-Encoding', 'identity') not in ('identity', ''):
                raise FeedError('compressed responses are not accepted')
            length = response.headers.get('Content-Length')
            # ASCII digits only: int() takes other digits too, and some, such as '²', it refuses.
            length = int(length) if length and length.isascii() and length.isdigit() else None
            if length is not None and length > MAX_FEED_BYTES:
                raise FeedError('feed exceeds 16 MiB')
            body = bytearray()
            deadline = time.monotonic() + timeout * 3
            while True:
                part = response.read(65536)
                if not part:
                    break
                body += part
                if len(body) > MAX_FEED_BYTES:
                    raise FeedError('feed exceeds 16 MiB')
                if time.monotonic() > deadline:
                    raise FeedError('feed download took too long')
            # A connection that closes early ends the read as the end of a whole body would: only the length the
            # server gave tells a feed cut short, and a part of a feed must not replace the last good copy.
            if length is not None and not response.chunked and len(body) != length:
                raise FeedError(f'feed download was cut short ({len(body)} of {length} bytes)')
            return response.status, bytes(body), response.headers.get('ETag'), response.headers.get('Last-Modified')
    except urllib.error.HTTPError as exc:
        if exc.code == 304:
            return 304, None, None, None
        raise FeedError(f'HTTP {exc.code}') from None
    except http.client.HTTPException as exc:
        # Not an OSError: a reply that is not HTTP, a chunked body cut short, an unusable redirect address.
        raise FeedError(f'the reply could not be read ({type(exc).__name__})') from None


def _fetch_misp(source, meta, fetcher):
    """A MISP feed as (status, indicators, etag, last_modified, {key: last seen}, counts with a digest)."""
    from . import misp_feed
    status, found, dates, info = misp_feed.fetch_feed(source, meta, fetcher, _key)
    if status == 304:
        return 304, None, info['etag'], info['last_modified'], None, None
    counts = dict(info['misp'], digest=dict(manifest=hashlib.sha256(info['body']).hexdigest(),
                                             indicators=sorted(_key(v) for v in found)))
    return 200, found, info['etag'], info['last_modified'], dates, counts


def _read_dates(directory, source):
    """{indicator key: last seen} a MISP feed's copy keeps, or {}."""
    if source.format != 'misp':
        return {}
    try:
        value = json.loads((directory / f'{source.name}.dates.json').read_text(encoding='utf-8'))
    except (OSError, ValueError, RecursionError):
        return {}
    return {k: v for k, v in value.items() if isinstance(k, str) and isinstance(v, str)} \
        if type(value) is dict else {}


# ---------------------------------------------------------------- state

def _private_dir(path):
    path = Path(path).expanduser()
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise FeedError(f'feed state folder {path} must be a private directory owned by you')
    return path


def _write_atomic(path, data):
    handle, temporary = tempfile.mkstemp(prefix='.feed-', dir=path.parent)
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


def _read_state(directory, source):
    """A source's cached copy, only if it was fetched from this URL in this format."""
    try:
        meta = json.loads((directory / f'{source.name}.json').read_text(encoding='utf-8'))
        lines = (directory / f'{source.name}.txt').read_text(encoding='utf-8').splitlines()
    except (OSError, ValueError, RecursionError):
        return None, []
    if (type(meta) is not dict or meta.get('schema') != SCHEMA
            or meta.get('url') != source.url or meta.get('format') != source.format):
        # A renamed URL or format must not reuse another endpoint's indicators or validators.
        return None, []
    try:
        entries = [value for value, _ in parse_lines(lines)]
    except ValidationError:
        return None, []
    return meta, entries


def _now():
    return datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def _age_hours(stamp, now=None):
    try:
        then = datetime.strptime(stamp, '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None
    age = ((now or datetime.now(timezone.utc)) - then).total_seconds() / 3600
    return age if age >= 0 else None


# ---------------------------------------------------------------- refresh

def refresh(settings, *, fetcher=fetch, only_if_older_minutes=None, list_fetch=None):
    """Refresh every source, then rebuild the output watchlist. Returns a report."""
    if not settings.sources:
        raise FeedError('no [[feeds.source]] is configured')
    state = _private_dir(settings.state_dir)
    report = dict(schema='megalodon-feed-refresh-v1', refreshed_at=_now(), sources={})
    for source in settings.sources:
        meta, entries = _read_state(state, source)
        item = dict(format=source.format, url_host=urllib.parse.urlsplit(source.url).hostname)
        if only_if_older_minutes is not None and meta:
            now = datetime.now(timezone.utc)
            checked_age = _age_hours(meta.get('checked_at'), now=now)
            validated_age = _age_hours(meta.get('validated_at'), now=now)
            if checked_age is not None and validated_age is not None and checked_age * 60 < only_if_older_minutes:
                item.update(status='skipped_recent', indicators=len(entries), fetched_at=meta.get('fetched_at'),
                            validated_at=meta.get('validated_at'), stale=validated_age > settings.stale_hours)
                report['sources'][source.name] = item
                continue
        try:
            dates = None
            if source.format == 'misp':
                status, body, etag, modified, dates, misp_counts = _fetch_misp(source, meta, fetcher)
            else:
                status, body, etag, modified = fetcher(source, meta)
            if status == 304:
                if meta is None:
                    raise FeedError('server reported no change but no earlier copy exists')
                stamp = _now()
                meta = dict(meta, checked_at=stamp, validated_at=stamp)
                item.update(status='not_modified', indicators=len(entries))
            else:
                if source.format == 'misp':
                    parsed, invalid = body, misp_counts['unreadable']
                    body = json.dumps(misp_counts['digest'], sort_keys=True).encode('utf-8')
                else:
                    try:
                        text = body.decode('utf-8-sig')
                    except UnicodeDecodeError:
                        raise FeedError('feed is not UTF-8 text') from None
                    parsed, invalid = parse_feed(text, source.format)
                if not parsed or (invalid > len(parsed) and source.format != 'misp'):
                    raise FeedError(f'content does not look like a {source.format} feed '
                                    f'({len(parsed)} indicators, {invalid} unreadable lines)')
                unique = list({_key(v): v for v in parsed}.values())
                truncated = max(0, len(unique) - source.max_entries)
                entries = unique[:source.max_entries]
                stamp = _now()
                meta = dict(schema=SCHEMA, url=source.url, format=source.format, fetched_at=stamp, checked_at=stamp,
                            validated_at=stamp, etag=etag, last_modified=modified,
                            sha256=hashlib.sha256(body).hexdigest(), indicators=len(entries), invalid_lines=invalid,
                            truncated=truncated)
                _write_atomic(state / f'{source.name}.txt',
                              render(((v, '') for v in entries), f'feed {source.name}').encode('utf-8'))
                if dates is not None:
                    kept = {_key(v): dates.get(_key(v)) for v in entries}
                    _write_atomic(state / f'{source.name}.dates.json', json.dumps(kept, sort_keys=True).encode())
                    meta['misp'] = {k: v for k, v in misp_counts.items() if k != 'digest'}
                    item['misp'] = meta['misp']
                item.update(status='updated', indicators=len(entries), invalid_lines=invalid, truncated=truncated)
            try:
                # Listing history for `feeds lifetimes` (a 304 only confirms the list); never fails the refresh.
                feed_lifetimes.record(state, source.name, [_key(v) for v in entries], stamp,
                                      truncated=bool(meta.get('truncated')), url=source.url, write=_write_atomic,
                                      limit=source.max_entries)
            except OSError as exc:
                item['history'] = f'not recorded ({type(exc).__name__})'
            _write_atomic(state / f'{source.name}.json', json.dumps(meta, sort_keys=True).encode('utf-8'))
            item.update(fetched_at=meta.get('fetched_at'), validated_at=meta.get('validated_at'))
        except (FeedError, MispFeedError, AlertConfigError, OSError, urllib.error.URLError) as exc:
            # Keep the last good copy; a failed download never empties coverage.
            reason = str(exc) if isinstance(exc, (FeedError, AlertConfigError)) else type(exc).__name__
            item.update(status='failed', error=reason[:200], indicators=len(entries),
                        fetched_at=meta.get('fetched_at') if meta else None,
                        validated_at=meta.get('validated_at') if meta else None)
        age = _age_hours(item.get('validated_at'))
        item['stale'] = age is None or age > settings.stale_hours
        report['sources'][source.name] = item
    if settings.warninglists:
        from . import warninglists
        # Only lists the operator already fetched once are kept fresh here; nothing new is downloaded unasked.
        lists = warninglists.update(settings.warninglists, settings.state_dir, fetch=list_fetch,
                                    only_kept_older_than_days=warninglists.REFRESH_DAYS)['lists']
        report['warninglists'] = {n: v['status'] for n, v in lists.items()}
    report['output'] = build_output(settings)
    return report


def decay_score(source, validated_at, now=None):
    """The source's score now, by the polynomial decaying model: base * (1 - (age / lifetime) ** (1 / speed)),
    the age counted from the last time the copy was confirmed current (downloaded or a 304). None: no decay set.
    A copy with no confirmed time, or one dated in the future, scores 0."""
    if not source.lifetime_days:
        return None
    hours = _age_hours(validated_at, now=now)
    if hours is None:
        return 0.0
    ratio = hours / 24 / source.lifetime_days
    if ratio >= 1:
        return 0.0
    return round(source.base_score * (1 - ratio ** (1 / source.decay_speed)), 1)


def _decayed(source, score):
    return score is not None and score < source.decay_threshold


def build_output(settings):
    """Base list first, then each feed in order, deduplicated and capped; atomic write."""
    state = _private_dir(settings.state_dir)
    entries, seen, dropped = [], set(), 0
    # The service refuses a watchlist over 8 MiB, so the output stays well inside it.
    budget = MAX_WATCHLIST_BYTES - 4096

    def add(indicator, label):
        nonlocal dropped, budget
        key = _key(indicator)
        if key in seen:
            return
        size = len(key.encode()) + (len(label.encode()) + 4 if label else 0) + 1
        if len(seen) >= MAX_INDICATORS or size > budget:
            dropped += 1
            return
        budget -= size
        seen.add(key)
        entries.append((indicator, label))
    base = 0
    if settings.base:
        # The base list gets the same owner-private checks the service applies.
        try:
            text = _read_private(str(Path(settings.base).expanduser())).decode('utf-8')
        except UnicodeDecodeError:
            raise FeedError('the base watchlist must be UTF-8 text') from None
        for indicator, label in parse_lines(watchlist_lines(text)):
            add(indicator, label)
        base = len(entries)
    counts, guard = {}, None
    if settings.warninglists:
        from . import warninglists
        guard, applied = warninglists.matcher(settings.warninglists, settings.state_dir)
        applied.update(action=settings.warninglist_action, hits={}, by_feed={})
    decay = {}
    for source in settings.sources:
        meta, items = _read_state(state, source)
        before = len(entries)
        score = decay_score(source, meta.get('validated_at') if meta else None)
        if score is not None:
            decay[source.name] = dict(score=score, threshold=source.decay_threshold,
                                      left_out=len(items) if _decayed(source, score) else 0)
            if _decayed(source, score):
                # A copy not confirmed current for too long has decayed below its threshold: it stops matching.
                counts[source.name] = 0
                continue
        dates = _read_dates(state, source) if score is not None else {}
        aged = 0
        for indicator in items:
            mine = score
            if dates:
                # A MISP feed dates each indicator: it decays from when MISP last saw it, never above its source.
                last = dates.get(_key(indicator))
                own = decay_score(source, last) if last else score
                mine = min(score, own)
                if _decayed(source, mine):
                    aged += 1
                    continue
            label = f'feed:{source.name}' + (f' score:{mine:g}' if mine is not None else '')
            hit = guard.match(indicator) if guard else None
            if hit:
                applied['hits'][hit] = applied['hits'].get(hit, 0) + 1
                applied['by_feed'][source.name] = applied['by_feed'].get(source.name, 0) + 1
                if settings.warninglist_action == 'drop':
                    continue
                label += f' warninglist:{hit}'
            add(indicator, _label(label))
        counts[source.name] = len(entries) - before
        if score is not None and aged:
            decay[source.name]['left_out'] = aged
    output = Path(settings.output).expanduser()
    output.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    text = render(entries, f'MEGALODON feeds watchlist, generated {_now()}; edit the base list, not this file')
    parse_lines(watchlist_lines(text))  # The output must load exactly as the service will read it.
    write_private(output, text, replace=True)
    result = dict(path=str(output), indicators=len(entries), from_base=base, from_feeds=counts,
                  dropped_over_limit=dropped)
    if settings.warninglists:
        result['warninglists'] = applied
    if decay:
        result['decay'] = decay
    return result


def status(settings):
    state = Path(settings.state_dir).expanduser()
    result = dict(schema='megalodon-feed-status-v1', output=str(Path(settings.output).expanduser()), sources={})
    for source in settings.sources:
        meta, entries = _read_state(state, source) if state.is_dir() else (None, [])
        age = _age_hours(meta.get('validated_at')) if meta else None
        result['sources'][source.name] = dict(
            format=source.format, indicators=len(entries), fetched_at=meta.get('fetched_at') if meta else None,
            checked_at=meta.get('checked_at') if meta else None,
            validated_at=meta.get('validated_at') if meta else None,
            stale=age is None or age > settings.stale_hours)
        score = decay_score(source, meta.get('validated_at') if meta else None)
        if score is not None:
            result['sources'][source.name].update(score=score, decayed=_decayed(source, score))
    if settings.warninglists:
        from . import warninglists
        result['warninglists'] = warninglists.status(settings.warninglists, settings.state_dir)['lists']
    return result
