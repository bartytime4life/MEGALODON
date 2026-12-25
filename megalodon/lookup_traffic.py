"""What the stored traffic says about one address, for `megalodon lookup` and the HUD's Look up panel.

Two places can hold it: the single store `megalodon run` writes, and the segments an installed HUD manages. Both are
read newest first in small steps under one time limit, so a large store costs the reader seconds, never the writer
its lock. What there was no time for, or could not be read, is said: an address the read part does not hold is not an
address that was never seen.

The segment a HUD is writing is read only by that HUD, through its own reader and lock. From the command line the
sealed ones are read, as `managed_detections` explains.

Metadata only: addresses, ports, protocol, sizes and times. Nothing is written, resolved or sent.
"""
from __future__ import annotations

from contextlib import contextmanager
import json
import sqlite3
from threading import RLock
import time

from .packet_qualification import QUALIFIED_RUN_SQL

SECONDS = 4.0
PAGE_EVENTS = 4_000              # ids per step: fits the store's own query budget when every event matches
MAX_GROUPS = 500
MAX_ALERTS = 50
MAX_RECORDS = 200                # flow and sensor records taken from one segment
CATEGORIES = {'packets', 'packet_rollups', 'flows', 'findings'}


def _short(column, limit):
    return (f"CASE WHEN typeof({column})='text' AND length(CAST({column} AS BLOB)) BETWEEN 1 AND {limit} "
            f"THEN {column} ELSE NULL END")


# The service port is the lower of the two: an address that answers sends to a new high port each time.
CONVERSATIONS = f"""SELECT {_short('e.src_ip', 45)}, {_short('e.dst_ip', 45)}, {_short('e.protocol', 16)},
 CASE WHEN e.src_port<e.dst_port THEN e.src_port ELSE e.dst_port END, COUNT(*), SUM(e.byte_count),
 MIN({_short('e.observed_at', 40)}), MAX({_short('e.observed_at', 40)})
 FROM events e JOIN ingestion_run_events l ON l.event_id=e.id JOIN ingestion_runs r ON r.id=l.run_id
 WHERE e.id>=? AND e.id<? AND (e.src_ip=? OR e.dst_ip=?) AND {QUALIFIED_RUN_SQL}
 GROUP BY 1,2,3,4 ORDER BY 5 DESC LIMIT {MAX_GROUPS + 1}"""  # noqa: S608 - source-owned columns only
DETECTIONS = f"""SELECT {_short('d.detected_at', 40)}, {_short('d.rule_id', 64)}, {_short('d.severity', 8)},
 {_short('e.src_ip', 45)}, {_short('e.dst_ip', 45)}
 FROM events e JOIN detections d ON d.event_id=e.id
 JOIN ingestion_run_events l ON l.event_id=e.id JOIN ingestion_runs r ON r.id=l.run_id
 WHERE e.id>=? AND e.id<? AND (e.src_ip=? OR e.dst_ip=?) AND {QUALIFIED_RUN_SQL}
 ORDER BY d.id DESC LIMIT {MAX_ALERTS + 1}"""  # noqa: S608 - source-owned columns only
RECORDS = f"""SELECT {_short('observed_at', 40)}, {_short('source', 96)}, data FROM records
 WHERE length(CAST(data AS BLOB))<=32768 AND instr(data, ?)>0 ORDER BY id DESC
 LIMIT {MAX_RECORDS + 1}"""  # noqa: S608 - source-owned columns only


class Found:
    """Conversations and alerts gathered from every store read, and what was left out."""

    def __init__(self, address):
        self.address = address
        self.groups, self.alerts, self.gaps = {}, [], []
        self.stores = 0                       # stores or segments read
        self.packets = 0
        self.at_least = False

    def talk(self, src, dst, protocol, port, count, size, first, last):
        if self.address not in (src, dst) or not isinstance(src, str) or not isinstance(dst, str):
            return
        count = count if type(count) is int and count > 0 else 0
        entry = self.groups.setdefault((src, dst, protocol or 'OTHER', port if type(port) is int else None),
                                       dict(packets=0, bytes=0, first=None, last=None))
        entry['packets'] += count
        entry['bytes'] += size if type(size) is int and size > 0 else 0
        entry['first'] = min(filter(None, (entry['first'], first)), default=None)
        entry['last'] = max(filter(None, (entry['last'], last)), default=None)
        self.packets += count

    def alert(self, at, rule, severity, src, dst, source):
        if self.address in (src, dst):
            self.alerts.append(dict(at=at, rule=rule or 'unnamed rule', severity=severity, src=src, dst=dst,
                                    source=source))

    def page(self, conversations, detections):
        self.at_least = self.at_least or len(conversations) > MAX_GROUPS or len(detections) > MAX_ALERTS
        for row in conversations:
            self.talk(*row)
        for at, rule, severity, src, dst in detections:
            self.alert(at, rule, severity, src, dst, 'packet detector')

    def record(self, at, source, data):
        """One flow, sensor alert or compacted record of a managed segment."""
        try:
            data = json.loads(data)
            kind = data.get('kind')
            if kind == 'finding_v1':
                event, detection = data['event'], data['detection']
                self.alert(detection.get('detected_at') or at, detection.get('rule_id'), detection.get('severity'),
                           event.get('src_ip'), event.get('dst_ip'), 'packet detector, compacted')
            elif 'signature' in data:
                level = {1: 'HIGH', 2: 'MEDIUM', 3: 'LOW', 4: 'LOW'}.get(data.get('severity'))
                self.alert(at, data['signature'], level, data.get('src_ip'), data.get('dst_ip'), source)
            else:
                ports = [p for p in (data.get('src_port'), data.get('dst_port')) if type(p) is int]
                if kind == 'conversation_v1':
                    count, size, first, last = (data.get(k) for k in ('packet_count', 'byte_count', 'first_at',
                                                                      'last_at'))
                else:
                    count = sum(v for v in (data.get('sent_packets'), data.get('received_packets')) if type(v) is int)
                    size = sum(v for v in (data.get('sent_bytes'), data.get('received_bytes')) if type(v) is int)
                    first, last = data.get('first_seen') or at, data.get('last_seen') or at
                self.talk(data.get('src_ip'), data.get('dst_ip'), data.get('protocol'), min(ports, default=None),
                          count, size, first, last)
        except (ValueError, TypeError, KeyError, AttributeError, RecursionError):
            self.gaps.append('a stored record was damaged and is left out')


def _store(path, found, deadline):
    """The single store at `path`; False when there is none."""
    from .dashboard_traffic import TrafficDashboardStore
    from .storage import StorageSchemaError
    try:
        with TrafficDashboardStore(path) as store:
            before, last, size = None, None, PAGE_EVENTS
            while before != 0:
                if time.monotonic() > deadline:
                    found.gaps.append(f'the traffic store is large: only its newest {last - before:,} events were '
                                      'read in the time allowed')
                    break
                try:
                    page = store.lookup_page(found.address, before, size)
                except StorageSchemaError as exc:
                    # Events with many findings each cost more: take fewer at a time.
                    if str(exc) != 'DASHBOARD_STORE:READ_BUDGET_EXCEEDED' or size < 100:
                        raise
                    size //= 4
                    continue
                before, conversations, detections = page
                last = last or before + size
                found.page(conversations, detections)
        found.stores += 1
    except StorageSchemaError as exc:
        if str(exc) in ('DASHBOARD_STORE:NO_DIRECTORY', 'DASHBOARD_STORE:NO_DATABASE'):
            return False
        found.gaps.append(f'the traffic store could not be read ({exc})')
    return True


class Sealed:
    """The managed evidence of a HUD, read from outside it: only what the HUD has finished writing."""

    def __init__(self, directory, root, entries):
        self.lock = RLock()
        self._directory, self._root = directory, root
        self._catalog = dict(entries=entries)

    @contextmanager
    def _db(self, entry):
        from .managed_detections import sealed
        with sealed(self._directory, self._root, entry) as connection:
            connection.row_factory = sqlite3.Row
            yield connection

    def available_sources(self):
        from .evidence_storage import EvidenceStorage
        return EvidenceStorage.available_sources(self)

    def derived_available(self, entry):
        from .evidence_storage import EvidenceStorage
        return EvidenceStorage.derived_available(self, entry)


def _usable(entry):
    from .managed_detections import _ID, _when
    return (type(entry) is dict and type(entry.get('id')) is str and _ID.fullmatch(entry['id'])
            and (entry.get('legacy') or entry.get('path') == entry['id'] + '.db')
            and all(type(entry.get(key)) is int for key in ('dev', 'ino')) and type(entry.get('category')) is str
            and type(entry.get('state')) is str
            and entry.get('kind') in ('core', 'generic', 'receipt') and _when(entry.get('created_at')) is not None)


def _segments(evidence, found, deadline):
    from .managed_detections import ManagedError
    from .retained_history import RetainedEvidenceReader
    from .storage import StorageSchemaError
    failures = (OSError, ValueError, KeyError, TypeError, sqlite3.Error, ManagedError, StorageSchemaError)
    reader, later = RetainedEvidenceReader(evidence), time.time() + 86400
    sources, gaps = reader._sources(0, later, watermarks=False, categories=CATEGORIES)
    found.gaps += [gap.rstrip('.') for gap in gaps]
    entries = sorted((entry for entry, _ in sources), key=lambda e: e['created_at'], reverse=True)
    unread = 0
    for index, entry in enumerate(entries):
        if time.monotonic() > deadline:
            found.gaps.append(f'{len(entries) - index} of {len(entries)} segments of recorded traffic, the oldest, '
                              'were not read in the time allowed')
            break
        try:
            if entry['kind'] == 'core':
                before = None
                while before != 0 and time.monotonic() <= deadline:
                    # One step at a time under the lock, so a recording HUD waits for a step, not for the segment.
                    with evidence.lock, evidence._db(entry) as db:
                        if before is None:
                            before = (db.execute('SELECT MAX(id) FROM events').fetchone()[0] or 0) + 1
                        first = max(before - PAGE_EVENTS, 0)
                        bounds = (first, before, found.address, found.address)
                        page = ([tuple(r) for r in db.execute(CONVERSATIONS, bounds)],
                                [tuple(r) for r in db.execute(DETECTIONS, bounds)])
                    before = first
                    found.page(*page)
                if before:
                    raise ValueError('not read to its end')
            else:
                if entry['category'] == 'packet_rollups':
                    # The shared reader first checks that a summary covers every packet it stands for.
                    pages = reader._pages(entry, 1, 0, later, page_size=1)
                    try:
                        next(pages, None)
                    finally:
                        pages.close()
                with evidence.lock, evidence._db(entry) as db:
                    rows = [tuple(r) for r in db.execute(RECORDS, (json.dumps(found.address),))]
                found.at_least = found.at_least or len(rows) > MAX_RECORDS
                for row in rows[:MAX_RECORDS]:
                    found.record(*row)
            found.stores += 1
        except failures:
            unread += 1
    if unread:
        found.gaps.append(f'{unread} of {len(entries)} segments of recorded traffic could not be read whole')


def search(address, *, db_path=None, evidence=None, home=None, seconds=SECONDS):
    """Found for `address`, or None when no traffic was ever stored here. `evidence` is the running HUD's own store;
    without it, the sealed segments of this account's HUD are read."""
    import os

    from . import managed_detections as managed
    from .storage import StorageSchemaError, _open_private_directory
    found, deadline = Found(address), time.monotonic() + seconds
    kept = False
    if evidence is not None and evidence.enabled:
        _segments(evidence, found, deadline)          # its catalog lists the single store too
        kept = found.stores > 0 or bool(found.gaps)
    else:
        if db_path:
            kept = _store(db_path, found, deadline)
        if managed.kept(home):
            kept, root = True, managed.folder(home)
            try:
                directory = _open_private_directory(root, create=False, prefix='EVIDENCE')
                try:
                    listed = managed._catalog(directory, root)
                    entries = [e for e in listed if _usable(e) and not e.get('legacy')]
                    if any(e.get('category') in CATEGORIES and e.get('state') == 'open' for e in entries):
                        found.gaps.append('what the running HUD recorded in about the last hour is read only by the '
                                          'HUD: use its Look up panel')
                    if len(entries) < sum(not (type(e) is dict and e.get('legacy')) for e in listed):
                        found.gaps.append('some entries of the recorded traffic catalog could not be used')
                    _segments(Sealed(directory, root, [e for e in entries if e['state'] != 'open']), found, deadline)
                finally:
                    os.close(directory)
            except (managed.ManagedError, StorageSchemaError, OSError, KeyError) as exc:
                found.gaps.append(f'the traffic the HUD recorded could not be read: {exc}')
    if not kept:
        return None
    found.gaps = list(dict.fromkeys(found.gaps))
    return found
