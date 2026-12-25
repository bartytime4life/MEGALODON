"""Locally cached public incident lists for the INTEL incident atlas.

Two fixed publisher URLs are fetched by the reviewed knowledge download worker
(exact HTTPS destination, no proxy or redirect, bounded size and time). Only
normalized display fields are kept in a private directory; links, screenshots,
onion addresses and descriptions are discarded before anything is saved. Network
work runs only from the background schedule or an explicit same-origin action,
never from a GET handler. Nothing about this computer is sent to the publishers.
"""
from __future__ import annotations

import csv
from datetime import datetime
import gzip
import hashlib
import io
import json
from pathlib import Path
import re
import secrets
from threading import Event, RLock, Thread
import time
import zlib

from .country_points import POINTS
from .evidence_storage import utc
from .knowledge_sources import EUREPOC_URL, RANSOMWARE_URL, bounded_json, fetch
from .local_install import _atomic_write, _owned_directory, _regular_owned_file

SCHEMA = 'megalodon-incident-atlas-v1'
SOURCES = {
    'rl': dict(name='ransomware.live recent victims', url=RANSOMWARE_URL, limit=8 * 1024**2,
               every=6 * 3600, minimum=1800, rows=1500, home='https://www.ransomware.live/',
               license='Free for non-commercial use with attribution: Source: Ransomware.live',
               terms='https://www.ransomware.live/t&c'),
    'eu': dict(name='EuRepoC Global Dataset of Cyber Incidents 1.3', url=EUREPOC_URL, limit=24 * 1024**2,
               every=7 * 86400, minimum=3600, rows=6000, home='https://eurepoc.eu/',
               license='CC BY-NC 4.0: European Repository of Cyber Incidents (EuRepoC)',
               terms='https://zenodo.org/records/14965395'),
}
URLS = frozenset(source['url'] for source in SOURCES.values())
RETRY = 3600
# How often the operator may ask MEGALODON to check ransomware.live, in seconds. The
# publisher caches its API for 30 minutes, so hourly is the fastest useful choice.
EVERY_CHOICES = (3600, 6 * 3600, 86400)
TEXT_BAD = re.compile(r'[\x00-\x1f\x7f​-‏‪-‮⁠-⁤﻿]')
EMPTY = re.compile(r'(?:n/?a|not found|not available|unknown|none|null)', re.I)
ISO_DAY = re.compile(r'([0-9]{4}-[0-9]{2}-[0-9]{2})(?:[T ][0-9]{2}:[0-9]{2}(?::[0-9]{2}(?:\.[0-9]{1,6})?)?)?(?:Z|[+-][0-9]{2}:?[0-9]{2})?')
DOTTED_DAY = re.compile(r'([0-9]{2})\.([0-9]{2})\.([0-9]{4})')


def _text(value, maximum):
    if not isinstance(value, str):
        return ''
    value = ' '.join(value.split())
    if len(value) > maximum or TEXT_BAD.search(value):
        raise ValueError('Unsupported text')
    return '' if EMPTY.fullmatch(value) else value


def _day(value):
    if value in (None, ''):
        return ''
    match = ISO_DAY.fullmatch(value) if isinstance(value, str) and len(value) <= 40 else None
    if not match:
        raise ValueError('Unsupported date')
    datetime.strptime(match.group(1), '%Y-%m-%d')
    return match.group(1)


def _list(value, maximum):
    out = []
    for part in str(value or '').split(';'):
        item = _text(part, maximum)
        if item and item not in out:
            out.append(item)
    return ', '.join(out[:6])


def _row(source, title, actor, countries, category, date, note, identifier=''):
    return dict(source=source, id=identifier, title=title, actor=actor, countries=countries,
                category=category, date=date, note=note)


def parse_ransomware(raw):
    data = bounded_json(raw)
    if not isinstance(data, list) or not data:
        raise ValueError('Unsupported ransomware.live list')
    rows, seen, skipped = [], set(), 0
    for record in data:
        try:
            if not isinstance(record, dict):
                raise ValueError('Record is not an object')
            title, actor = _text(record.get('victim'), 200), _text(record.get('group'), 80)
            country = record.get('country') or ''
            if not title or not actor or not isinstance(country, str):
                raise ValueError('Missing fields')
            country = country.strip().upper()
            discovered, attacked = _day(record.get('discovered')), _day(record.get('attackdate'))
            date = discovered or attacked
            key = (title.casefold(), actor.casefold(), date)
            if not date or key in seen:
                raise ValueError('Undated or duplicate')
            seen.add(key)
            rows.append(_row('rl', title, actor, [country] if country in POINTS else [],
                             _text(record.get('activity'), 80), date,
                             f'Reported attack day {attacked}' if attacked and attacked != discovered else ''))
        except ValueError:
            skipped += 1
    return rows, skipped


def parse_eurepoc(raw):
    # csv.Error is not a ValueError, and an empty file ends the reader at once: both would escape the refusal the
    # update and the saved-file import expect.
    try:
        return _parse_eurepoc(raw)
    except csv.Error as exc:
        raise ValueError(f'EuRepoC file is not valid CSV: {exc}') from None
    except StopIteration:
        raise ValueError('EuRepoC file is empty') from None


def _parse_eurepoc(raw):
    text = raw.decode('utf-8-sig')
    reader = csv.reader(io.StringIO(text, newline=''), strict=True)
    header = next(reader)
    index = {}
    for position, name in enumerate(header):
        index.setdefault(name, position)
    needed = ('incident_id', 'name', 'start_date', 'incident_type', 'receiver_country_alpha_2_code',
              'receiver_category', 'initiator_country')
    if any(name not in index for name in needed):
        raise ValueError('Unsupported EuRepoC columns')
    rows, seen, skipped = [], set(), 0
    for count, cells in enumerate(reader):
        if count >= 20000:
            raise ValueError('EuRepoC file exceeds its row limit')
        try:
            if len(cells) != len(header):
                raise ValueError('Ragged row')
            identifier = cells[index['incident_id']].strip()
            if not re.fullmatch(r'[0-9]{1,8}', identifier) or identifier in seen:
                raise ValueError('Bad identity')
            seen.add(identifier)
            match = DOTTED_DAY.fullmatch(cells[index['start_date']].strip())
            if not match:
                raise ValueError('Bad date')
            date = f'{match.group(3)}-{match.group(2)}-{match.group(1)}'
            datetime.strptime(date, '%Y-%m-%d')
            title = _text(cells[index['name']], 300)
            if not title:
                raise ValueError('Untitled')
            countries = []
            for part in cells[index['receiver_country_alpha_2_code']].split(';'):
                code = part.strip().upper()
                if code in POINTS and code not in countries:
                    countries.append(code)
            initiator, kind = _list(cells[index['initiator_country']], 80), _list(cells[index['incident_type']], 80)
            rows.append(_row('eu', title, f'Initiator: {initiator}' if initiator else '', countries[:40],
                             _list(cells[index['receiver_category']], 80), date,
                             f'EuRepoC #{identifier}' + (f' · {kind}' if kind else ''), identifier))
        except (ValueError, IndexError):
            skipped += 1
    return rows, skipped


PARSERS = {'rl': parse_ransomware, 'eu': parse_eurepoc}


class IncidentAtlas:
    def __init__(self, home=None, *, clock=time.time, downloader=fetch):
        self.root = self._folder(home)
        self.clock, self.downloader = clock, downloader
        self.lock = RLock()
        self.stop = Event()
        self.thread = self.worker = None
        self.token = secrets.token_hex(16)
        self.busy = False
        self.path = self.root / 'state.json'
        self.state = dict(schema=SCHEMA, enabled=False, every=SOURCES['rl']['every'],
                          sources={key: dict(checked_at=0, retrieved_at=None, etag=None, sha256=None,
                                             count=0, skipped=0, error=None) for key in SOURCES})
        self.rows = {key: [] for key in SOURCES}
        if self.path.exists():
            value = json.loads(self._read(self.path, 16384))
            if value.get('schema') != SCHEMA or type(value.get('enabled')) is not bool:
                raise ValueError('Incident atlas state needs review')
            self.state['enabled'] = value['enabled']
            if value.get('every') in EVERY_CHOICES and type(value.get('every')) is int:
                self.state['every'] = value['every']
            for key in SOURCES:
                saved = value.get('sources', {}).get(key)
                if isinstance(saved, dict):
                    self.state['sources'][key].update({k: saved[k] for k in self.state['sources'][key] if k in saved})
        for key in SOURCES:
            cache = self.root / f'{key}.json.gz'
            if cache.exists():
                try:
                    rows = json.loads(gzip.decompress(self._read(cache, 8 * 1024**2)))
                    if not isinstance(rows, list):
                        raise ValueError('Invalid saved incident list')
                    self.rows[key] = [r for r in rows if self._valid(key, r)][:SOURCES[key]['rows']]
                except (OSError, ValueError, EOFError, zlib.error):
                    self.state['sources'][key]['error'] = 'The saved copy could not be read. The next update replaces it.'
            if not self.rows[key]:
                # Without usable rows the saved validators would let a 304 or an
                # unchanged payload skip rebuilding the cache.
                self.state['sources'][key].update(etag=None, sha256=None, retrieved_at=None, count=0, skipped=0)

    # File access. The Windows desktop keeps the same lists in its own app folder.
    @staticmethod
    def _folder(home):
        root = (Path.home() if home is None else Path(home)) / '.local/share/megalodon/incidents'
        _owned_directory(root, private=True)
        return root

    @staticmethod
    def _read(path, maximum):
        return _regular_owned_file(path, maximum=maximum)

    @staticmethod
    def _write(path, raw):
        _atomic_write(path, raw, 0o600)

    @staticmethod
    def _valid(key, row):
        return (isinstance(row, dict) and row.get('source') == key and set(row) == {
            'source', 'id', 'title', 'actor', 'countries', 'category', 'date', 'note'}
            and all(isinstance(row[k], str) for k in ('id', 'title', 'actor', 'category', 'date', 'note'))
            and isinstance(row['countries'], list) and all(isinstance(c, str) and c in POINTS for c in row['countries'])
            and re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2}', row['date']) is not None)

    def _every(self, key):
        return self.state['every'] if key == 'rl' else SOURCES[key]['every']

    def _save(self):
        self._write(self.path, (json.dumps(self.state, sort_keys=True) + '\n').encode())

    def snapshot(self, include_token=False):
        with self.lock:
            now = self.clock()
            sources = {}
            for key, definition in SOURCES.items():
                status = self.state['sources'][key]
                every = self._every(key)
                due = status['checked_at'] + (every if not status['error'] else min(RETRY, every))
                sources[key] = dict(name=definition['name'], home=definition['home'], terms=definition['terms'],
                                    license=definition['license'], retrieved_at=status['retrieved_at'],
                                    checked_at=utc(status['checked_at']) if status['checked_at'] else None,
                                    next_check_at=utc(max(now, due)) if self.state['enabled'] else None,
                                    every=self._every(key), count=len(self.rows[key]), skipped=status['skipped'],
                                    error=status['error'])
            value = dict(schema=SCHEMA, enabled=self.state['enabled'], every=self.state['every'],
                         every_choices=list(EVERY_CHOICES), state='updating' if self.busy else 'ready',
                         sources=sources, rows=[row for key in SOURCES for row in self.rows[key]])
            if include_token:
                value['token'] = self.token
            return value

    def action(self, body):
        if body == {'action': 'update'}:
            return self.update(manual=True)
        changes = {k: v for k, v in body.items() if k != 'action'}
        if (body.get('action') == 'configure' and changes and set(changes) <= {'enabled', 'every'}
                and ('enabled' not in changes or type(changes['enabled']) is bool)
                and ('every' not in changes or (type(changes['every']) is int and changes['every'] in EVERY_CHOICES))):
            with self.lock:
                previous = dict(self.state)
                self.state.update(changes)
                try:
                    self._save()
                except BaseException:
                    self.state.clear()
                    self.state.update(previous)
                    raise
            return self.snapshot(include_token=True)
        raise ValueError('Unsupported incident atlas action')

    def _due(self, manual):
        now = self.clock()
        due = []
        for key, definition in SOURCES.items():
            status = self.state['sources'][key]
            every = self._every(key)
            wait = definition['minimum'] if manual else (min(RETRY, every) if status['error'] else every)
            if now - status['checked_at'] >= wait:
                due.append(key)
        return due

    def update(self, manual=False):
        with self.lock:
            due = self._due(manual)
            if self.busy or not due:
                return self.snapshot(include_token=True)
            self.busy = True
            self.worker = Thread(target=self._update, args=(due,), name='megalodon-incident-update', daemon=True)
            self.worker.start()
        return self.snapshot(include_token=True)

    def _update(self, due):
        try:
            for key in due:
                if self.stop.is_set():
                    return
                definition, status = SOURCES[key], self.state['sources'][key]
                try:
                    raw, tag = self.downloader(definition['url'], definition['limit'], status['etag'], stop=self.stop)
                    changed = raw is not None and (
                        not self.rows[key] or hashlib.sha256(raw).hexdigest() != status['sha256'])
                    if changed:
                        rows, skipped = PARSERS[key](raw)
                        if not rows:
                            raise ValueError('No readable incidents')
                        rows.sort(key=lambda r: (r['date'], r['title']), reverse=True)
                        rows = rows[:definition['rows']]
                        self._write(self.root / f'{key}.json.gz',
                                    gzip.compress(json.dumps(rows, separators=(',', ':')).encode(), mtime=0))
                    with self.lock:
                        if changed:
                            self.rows[key] = rows
                            status.update(sha256=hashlib.sha256(raw).hexdigest(), skipped=skipped,
                                          retrieved_at=utc(self.clock()))
                        elif raw is None and status['retrieved_at'] is None:
                            raise ValueError('The publisher returned no initial content')
                        status.update(checked_at=self.clock(), etag=tag, count=len(self.rows[key]), error=None)
                except Exception:
                    if self.stop.is_set():
                        return
                    with self.lock:
                        status.update(checked_at=self.clock(), error=(
                            'Update failed. The previous copy stays in use; automatic retries require scheduled updates. '
                            'Check the internet connection or use a saved file below.'))
                with self.lock:
                    try:
                        self._save()
                    except OSError:
                        pass
        finally:
            with self.lock:
                self.busy = False

    def tick(self):
        with self.lock:
            if not self.state['enabled'] or self.busy:
                return
            self.update()

    def start(self):
        if self.thread and self.thread.is_alive():
            return
        self.stop.clear()

        def run():
            while not self.stop.wait(30):
                try:
                    self.tick()
                except (OSError, ValueError):
                    pass
        self.thread = Thread(target=run, name='megalodon-incident-schedule', daemon=True)
        self.thread.start()

    def close(self):
        self.stop.set()
        for thread in (self.thread, self.worker):
            if thread:
                thread.join(timeout=20)

