"""An explicit, read-only comparison of committed HUD evidence and the account's shadow reader."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import re
import os
import sqlite3
from threading import Lock
import time
from typing import ClassVar

from . import advisor, analyst, attack_stage, response_engine as engine, response_passes
from .execution_boundary import Stage0Denied, effects_denied
from .packet_qualification import hud_capture_projection
from .response_support import moment
from .storage import DashboardStore, _open_private_directory
from .managed_detections import ManagedError, sealed

_GATE = Lock()
_LIMIT = 1024 * 1024  # A larger response file belongs in the terminal review.
_SCHEMA = 'megalodon-defenders-v1'


class ReviewStore(DashboardStore):
    """Only five columns. Keep the existing event and traffic readers unchanged."""

    _AUTHORIZED_READS: ClassVar[dict] = {
        'detections': frozenset({'id', 'detected_at', 'rule_id', 'severity', 'suppressed_reason'}),
    }

    @classmethod
    def rows(cls, manager, entry):
        """The HUD owner reads its open file. Sealed files stay immutable, including sidecars."""
        if entry['state'] == 'open':
            with manager._db(entry) as connection:
                return cls._select(connection)
        if entry['state'] != 'closed':
            return []
        directory = _open_private_directory(manager.root, create=False, prefix='EVIDENCE')
        try:
            with sealed(directory, manager.root, entry) as connection:
                return cls._select(connection)
        finally:
            os.close(directory)

    @classmethod
    def _select(cls, connection):
        connection.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 65536)
        connection.set_authorizer(cls._authorize)
        return [tuple(row) for row in connection.execute(
            "SELECT id, detected_at, rule_id, severity, suppressed_reason IS NOT NULL "
            "FROM detections ORDER BY id DESC LIMIT 51"
        )]


def _stamp(value):
    when = moment(value)
    return response_passes._stamp(when) if when else None


def _state(path):
    """Use the engine's owner check and validation with a smaller interactive byte budget."""
    if not path.exists():
        return {}, 'missing'
    state = json.loads(engine._private_file(path, 'response state', _LIMIT))
    if not isinstance(state, dict) or not engine._state_kept(state):
        raise ValueError('invalid state')
    return state, 'pending' if state.get('unwritten') else 'available'


def _coverage(state, now):
    passes = response_passes.view(state, now, 24)
    sources, unread = [], state.get('unread', {})
    for name, *_ in attack_stage.WATCHERS:
        reads = state.get('read', {}).get(name, [])
        since = unread.get(name, {}).get('since')
        last = reads[-1]['to'] if reads else None
        if last or since:
            sources.append(dict(name=name, last=_stamp(last), since=_stamp(since)))
    conflict = any(moment(span['to']) > now or moment(span['from']) > moment(span['to'])
                   for span in state.get('passes', []))
    deferred = state.get('last_deferred_count')
    if type(deferred) is not int or not 0 <= deferred <= response_passes.MAX_SOURCES:
        deferred = None
    return dict(last_pass=passes['last_pass'], running=passes['running'], clock_conflict=conflict,
                gaps=passes['missing'][-3:], gap_count=len(passes['missing']), unread=len(unread),
                sources=sources, deferred=deferred)


def _links(state):
    links = {}
    for incident in state.get('incidents', []):
        identifier = incident.get('id')
        if not isinstance(identifier, str) or not re.fullmatch('[0-9a-f]{12}', identifier):
            continue
        for key in incident['signals']:
            if isinstance(key, str) and key.startswith('network:'):
                if key in links and links[key] != identifier:
                    links[key] = None
                else:
                    links.setdefault(key, identifier)
    cursor = state.get('managed_cursor', {})
    done = cursor.get('done', []) if isinstance(cursor, dict) else []
    return links, {v for v in done if isinstance(v, str)} if type(done) is list else set()


def _project(window, state, now):
    """Neither a fresh pass nor a packet notification is a reviewed detection."""
    links, done = _links(state)
    segments, findings, incidents = [], [], set()
    for entry, rows, unique in window['windows']:
        segment = entry['id']
        if not re.fullmatch('[0-9a-f]{32}', segment):
            raise ValueError('invalid segment')
        sealed = entry['state'] == 'closed'
        phase = 'sealed' if sealed else 'open' if entry['state'] == 'open' else 'interrupted'
        capture = hud_capture_projection(entry) or {}
        complete = sealed and unique and segment in done
        created = moment(entry.get('created_at'))
        gap = ('identity_conflict' if not unique else 'interrupted' if phase == 'interrupted' else
               'clock' if created is None or created > now else
               'outside_window' if not complete and created < now - timedelta(hours=engine.AUTH_FIRST_HOURS) else
               'incomplete' if entry.get('recovered_incomplete') else None)
        segments.append(dict(segment=segment, phase=phase, start=_stamp(entry['first_at']),
                             end=_stamp(entry['last_at']), dropped=capture.get('dropped'),
                             skipped=capture.get('skipped'), read=complete, gap=gap, limited=len(rows) > 50))
        for number, stamp, rule, severity, suppressed in rows[:50]:
            if type(number) is not int or number < 1 or severity not in advisor.SEVERITIES:
                raise ValueError('invalid row')
            observed = moment(stamp)
            age = (now - observed).total_seconds() if observed else None
            linked = links.get(f'network:{segment[:12]}:{number}') if complete and not suppressed else None
            if linked:
                incidents.add(linked)
            status = ('suppressed' if suppressed else 'reviewed' if linked else
                      'unconfirmed' if complete or gap else 'awaiting')
            item = advisor.make_case('linux', [(rule, severity, 1, None)])['findings'][0]
            findings.append(dict(reference=f'{segment}:{number}', observed=_stamp(stamp), status=status,
                                 incident=linked, rule=item['rule'], severity=severity,
                                 age_seconds=int(age) if age is not None and age >= 0 else None,
                                 urgency=advisor.level_of(item)))
    actionable = [f for f in findings if f['status'] != 'suppressed']
    top = max(actionable, key=lambda f: (advisor.LEVELS.index(f['urgency']),
              advisor.SEVERITIES.index(f['severity']), f['status'] != 'reviewed'), default=None)
    advice = None
    if top:
        case = advisor.make_case('linux', [(top['rule'], top['severity'], 1, None)])
        result = advisor.advise(case)
        area, meaning = advisor.SIGNS[top['rule']]
        advice = dict(reference=top['reference'], reason=meaning, step=result['steps'][0]['text'],
                      alternative=analyst.NOTES.get(area, 'Check for expected maintenance at the same time.'))
    return dict(segments=segments, findings=findings, incidents=len(incidents), advice=advice,
                older_segments=window['older_segments'], pending=window['pending'], failures=window['write_failures'])


def snapshot(store, desk, *, now=None):
    """No startup, policy execution, second lease, privileged board, tool check or AI call."""
    from .evidence_storage import ManagedDashboardReader

    now = now or datetime.now(timezone.utc)
    result = dict(schema=_SCHEMA, checked=response_passes._stamp(now), status='unavailable',
                  review='unavailable', coverage=None, window=None)
    if desk is None or effects_denied() or not isinstance(store, ManagedDashboardReader):
        return result
    if not _GATE.acquire(blocking=False):
        return dict(result, status='busy')
    start = time.monotonic()
    errors = (ManagedError, sqlite3.Error, OSError, ValueError, TypeError, OverflowError, KeyError, AttributeError, RecursionError)
    try:
        state = {}
        try:
            state, result['review'] = _state(desk.response_state)
            result['coverage'] = _coverage(state, now)
            if result['review'] != 'available' or result['coverage']['clock_conflict']:
                state = {}
        except Stage0Denied:
            raise
        except errors:
            state, result['review'] = {}, 'unreadable'
        try:
            result['window'] = _project(store.review_window(), state, now)
            result['status'] = 'observed'
        except Stage0Denied:
            raise
        except errors:
            result['status'] = 'failed'
        return dict(result, duration_ms=round((time.monotonic() - start) * 1000, 1))
    finally:
        _GATE.release()
