"""Guardian requests: an outside assistant may ask for a response; the owner approves each one; enforcement acts.

An assistant (an AI agent, or a person's own script) that investigates incidents never acts and never names a
target of its own. It works through four calls:

* ``incidents``: which incidents are open, as rule names, severities, times and counts.
* ``case``: one incident as fixed fields, with numbered targets. The addresses, paths and program names behind the
  numbers stay here. No text an attacker could have written is in it.
* ``request``: one action from ``ACTIONS`` on one numbered target of a case, with a reason from ``REASONS``.
* ``outcome``: what became of a request.

A request does nothing until the owner reads it (``show``) and approves it (``approve``) with the code ``show``
printed, which covers the action, the target, its duration and the policy. Approval is checked against the evidence
and the response engine's guards as they are then, and appends one decision to the response ledger. The separate
``megalodon enforce`` step carries it out only when its own policy lists the action and the ``guardian-request``
playbook, and only after asking ``refusal`` here whether this exact request was approved and is still in force.

Off until ``enable``. ``disable`` withdraws every request, approved ones not yet carried out included. This module
starts no process, opens no connection, calls no model and changes nothing but its own private state file, its audit
file and, at approval, the response engine's ledger and rate counts.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import fcntl
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import select
import stat
import time

from . import response_engine as engine
from . import response_support as support
from .guardian_contract import ACTIONS, KINDS, MAX_WAITING, REASONS

PLAYBOOK = engine.GUARDIAN_PLAYBOOK
RULE = 'GUARDIAN_REQUEST'
CALL_SCHEMA = 'megalodon-guardian-call-v1'
CASE_SCHEMA = 'megalodon-guardian-case-v1'
REQUEST_SCHEMA = 'megalodon-guardian-request-v1'
REPLY_SCHEMA = 'megalodon-guardian-reply-v1'
STATE_SCHEMA = 'megalodon-guardian-state-v1'
STATE_NAME = 'guardian.json'
AUDIT_NAME = 'guardian-audit.jsonl'
DEFAULT_STATE = f'~/.local/state/megalodon/{STATE_NAME}'
MAX_REQUEST_BYTES = 2048
MAX_CALL_BYTES = 4096
CALL_SECONDS = 10
MAX_CASES = 64
MAX_REQUESTS = 256
MAX_ATTEMPTS_PER_HOUR = 60
MAX_TARGETS = 32
MAX_FINDINGS = 64
MAX_TAIL = 4 * 1024 * 1024
MAX_STATE_BYTES = 8 * 1024 * 1024
OPEN_HOURS = 24
_CASE = re.compile(r'case-[0-9a-f]{16}')
_REQUEST = re.compile(r'req-[0-9a-f]{16}')
_TARGET = re.compile(r't[1-9][0-9]?')
_INCIDENT = re.compile(r'[0-9a-f]{12}')
# A finding piped in by another tool may give any text as its rule name: only a plain one is repeated.
_RULE_NAME = re.compile(r'[A-Z][A-Z0-9_]{0,63}')
PLAYBOOK_TOML = f'''
[[response.playbook]]
name = "{PLAYBOOK}"
# Actions an outside assistant may ask for (`megalodon guardian`). Nothing here runs without the owner's approval of
# each request. Findings never match this playbook by themselves.
rules = ["{RULE}"]
min_severity = "HIGH"
actions = ["suspend_process", "block_address", "quarantine_file"]
block_minutes = 30
suspend_minutes = 60
'''


class GuardianError(ValueError):
    """Something the owner has to put right. The text may name local paths and is never sent to the assistant."""


class Refused(ValueError):
    """A request that is not admitted. `code` is one of a fixed set, so nothing local leaks through it."""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


def _now():
    return datetime.now(timezone.utc)


_iso = engine._iso


# ------------------------------------------------------------------ private state

class _Lock:
    def __init__(self, path):
        self.path = Path(path).with_name(Path(path).name + '.lock')

    def __enter__(self):
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.fd = os.open(self.path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        fcntl.flock(self.fd, fcntl.LOCK_EX)
        return self

    def __exit__(self, *exc):
        os.close(self.fd)


def _empty():
    return dict(schema=STATE_SCHEMA, enabled=False, epoch='', cases={}, requests={}, attempts=[])


def _well_formed(state):
    def book(value, fields):
        return type(value) is dict and all(
            type(item) is dict and all(type(item.get(name)) is kind for name, kind in fields.items())
            for item in value.values())
    return (type(state) is dict and set(state) == set(_empty()) and state['schema'] == STATE_SCHEMA
            and type(state['enabled']) is bool and type(state['epoch']) is str
            and type(state['attempts']) is list and all(support.moment(at) for at in state['attempts'])
            and book(state['cases'], dict(incident=str, created_at=str, targets=list))
            and all(support.moment(c['created_at']) and all(
                type(t) is dict and type(t.get('id')) is str and type(t.get('value')) is str
                and type(t.get('actions')) is list for t in c['targets']) for c in state['cases'].values())
            and book(state['requests'], dict(case=str, incident=str, action=str, target=str, value=str, reason=str,
                                             status=str, epoch=str, code=str, created_at=str, policy_sha256=str))
            and all(support.moment(r['created_at']) for r in state['requests'].values()))


def _read(path):
    if not os.path.lexists(path):
        return _empty()
    try:
        state = json.loads(engine._private_file(path, 'guardian state', MAX_STATE_BYTES))
    except (ValueError, RecursionError) as exc:
        raise GuardianError(str(exc) if isinstance(exc, engine.ResponseError)
                            else f'guardian state {path} is not valid JSON') from None
    if not _well_formed(state):
        raise GuardianError(f'guardian state {path} has an unsupported format; move it aside to start again')
    return state


def _write(path, state):
    newest = sorted(state['cases'].items(), key=lambda item: item[1]['created_at'])
    state['cases'] = dict(newest[-MAX_CASES:])
    newest = sorted(state['requests'].items(), key=lambda item: item[1]['created_at'])
    state['requests'] = dict(newest[-MAX_REQUESTS:])
    engine._atomic_write(path, json.dumps(state, sort_keys=True).encode())


def _pairs(items):
    out = {}
    for key, value in items:
        if key in out:
            raise ValueError('duplicate field')
        out[key] = value
    return out


class Guardian:
    """The guardian's store, beside the response engine's and enforcement's own files."""

    def __init__(self, *, policy=engine.DEFAULT_POLICY, ledger=engine.DEFAULT_LEDGER, response_state=engine.DEFAULT_STATE,
                 journal=None, state=None, protected=None, internal=None, clock=_now):
        from . import enforcement
        self.policy = Path(policy).expanduser()
        self.ledger = Path(ledger).expanduser()
        self.response_state = Path(response_state).expanduser()
        self.journal = Path(journal or enforcement.DEFAULT_JOURNAL).expanduser()
        self.state = Path(state).expanduser() if state else self.journal.with_name(STATE_NAME)
        self.audit = self.state.with_name(AUDIT_NAME)
        self.protected, self.internal, self.clock = protected, internal, clock

    # -------------------------------------------------------------- shared reads

    def _rules(self):
        rules = engine.load_policy(self.policy)
        playbook = next((p for p in rules.playbooks if p.name == PLAYBOOK), None)
        if playbook is None:
            raise GuardianError(f'the response policy has no "{PLAYBOOK}" playbook; `megalodon guardian playbook` '
                                'prints one to review and append')
        return rules, playbook

    def _log(self, event, now, **fields):
        engine._append_ledger(self.audit, [dict(schema=STATE_SCHEMA, event=event, at=_iso(now), **fields)])

    def _observations(self):
        """Findings by incident, from the end of the observations file, with merged incidents joined."""
        path = engine.observations_path(self.ledger)
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        except FileNotFoundError:
            return {}
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
                raise GuardianError(f'{path} must be a regular mode-600 file owned by you')
            start = max(0, info.st_size - MAX_TAIL)
            data = os.pread(fd, MAX_TAIL, start)
        finally:
            os.close(fd)
        if start:
            data = data[data.find(b'\n') + 1:]
        found = {}
        for line in data.splitlines():
            try:
                item = json.loads(line)
                kind = item['kind']
                if kind == 'merge':
                    found.setdefault(item['incident'], []).extend(found.pop(item['merged'], []))
                elif kind == 'finding':
                    signal = self._signal(item['signal'])
                    if support.moment(item['at']):
                        found.setdefault(item['incident'], []).append((item['at'], signal))
            except (ValueError, RecursionError, KeyError, TypeError, AttributeError):
                continue             # a torn or altered line is no evidence
        return {incident: rows for incident, rows in found.items()
                if type(incident) is str and _INCIDENT.fullmatch(incident) and rows}

    @staticmethod
    def _signal(raw):
        entities = {kind: {v for v in values if type(v) is str} for kind, values in raw['entities'].items()
                    if kind in engine.ENTITY_KINDS and type(values) is list}
        if not all(type(raw[name]) is str for name in ('key', 'source', 'rule_id', 'severity', 'observed_at')) \
                or raw['severity'] not in engine.RANK:
            raise ValueError('not a finding')
        return engine.Signal(raw['key'], raw['source'], raw['rule_id'], raw['severity'], raw['observed_at'],
                             str(raw.get('summary', '')), entities, str(raw.get('category', '')),
                             collection_complete=raw.get('collection_complete') is True)

    def _open(self, now):
        cutoff = now - timedelta(hours=OPEN_HOURS)
        return {incident: signals for incident, rows in self._observations().items()
                if (signals := [s for at, s in rows if cutoff <= support.moment(at) <= now + timedelta(minutes=1)])}

    def _guards(self, rules, response_state, now):
        return engine.Guards(rules, response_state, now, protected=self.protected,
                             internal=engine.owner_networks() if self.internal is None else self.internal)

    def _plan(self, rules, playbook, guards, signals, action, value, now):
        """The freshest finding that names this target, the plan for it, and the code of what stops it, if anything.

        Evidence ages from when the target was last seen, not from when anyone asked. A finding the response engine
        has seen again since (it re-reads the machine every few minutes) counts from that later time.
        """
        max_age = timedelta(minutes=rules.max_observation_age_minutes)
        index = guards.state.get('target_support')
        index = index if isinstance(index, dict) and guards.state.get('support_policy_sha256') == rules.digest else {}
        proof = support.proof(index, action, value)
        keys = {s.key for s in signals}
        seen_again = {r['key']: r['observed_at'] for r in proof['observations']
                      if isinstance(r, dict) and r.get('key') in keys and support.moment(r.get('observed_at'))}
        chosen = None
        for signal in signals:
            if engine.RANK[signal.severity] < engine.RANK[playbook.min_severity] \
                    or (playbook.sources and signal.source not in playbook.sources) \
                    or (playbook.categories and signal.category not in playbook.categories) \
                    or value not in engine._targets(action, signal, None):
                continue
            observed = max((at for at in (signal.observed_at, seen_again.get(signal.key)) if support.moment(at)),
                           key=support.moment, default='')
            if chosen is None or (support.moment(observed) and (
                    not support.moment(chosen[1]) or support.moment(observed) > support.moment(chosen[1]))):
                chosen = (signal, observed)
        if chosen is None:
            return None, None, 'TARGET_NOT_IN_INCIDENT'
        signal, observed = chosen
        plan = dict(action=action, target=value, effect=engine.ACTIONS[action]['effect'],
                    reversible=engine.ACTIONS[action]['reversible'], status='would_apply')
        if action == 'block_address':
            plan['minutes'] = min(playbook.block_minutes, rules.max_block_minutes)
        elif action == 'suspend_process' and playbook.suspend_minutes:
            plan['minutes'] = playbook.suspend_minutes
        signal = engine.Signal(signal.key, signal.source, signal.rule_id, signal.severity, observed, signal.summary,
                               signal.entities, signal.category, collection_complete=signal.collection_complete)
        if support.freshness(observed, now, max_age):
            return signal, plan, 'EVIDENCE_TOO_OLD'
        if playbook.require_corroboration:
            plan['support'] = proof
            if signal.collection_complete is not True or support.refusal(proof, action, value, now, max_age):
                return signal, plan, 'NEEDS_SECOND_SOURCE'
        if guards.check(action, value):
            return signal, plan, 'GUARD_REFUSED'
        return signal, plan, None

    # -------------------------------------------------------------- the assistant's side

    def incidents(self):
        now = self.clock()
        self._rules()
        if not _read(self.state)['enabled']:
            raise Refused('GUARDIAN_OFF')
        rows = [dict(incident=incident, findings=len(signals),
                     severity=max((s.severity for s in signals), key=engine.RANK.get),
                     rules=sorted({self._rule(s) for s in signals})[:16],
                     last_seen=self._time(max((s.observed_at for s in signals if support.moment(s.observed_at)),
                                              key=support.moment, default='')))
                for incident, signals in self._open(now).items()]
        rows.sort(key=lambda row: (row['last_seen'] or '', row['incident']), reverse=True)
        return dict(schema=REPLY_SCHEMA, status='ok', incidents=rows[:MAX_CASES], total=len(rows))

    @staticmethod
    def _rule(signal):
        return signal.rule_id if _RULE_NAME.fullmatch(signal.rule_id) else 'OTHER'

    @staticmethod
    def _time(text):
        moment = support.moment(text)
        return _iso(moment) if moment else None

    def case(self, incident):
        """One incident as fixed fields and numbered targets. What each number stands for is kept here."""
        now = self.clock()
        rules, playbook = self._rules()
        if type(incident) is not str or not _INCIDENT.fullmatch(incident):
            raise Refused('UNKNOWN_INCIDENT')
        with _Lock(self.state):
            state = _read(self.state)
            if not state['enabled']:
                raise Refused('GUARDIAN_OFF')
            signals = self._open(now).get(incident)
            if not signals:
                raise Refused('UNKNOWN_INCIDENT')
            signals = signals[-MAX_FINDINGS:]
            guards = self._guards(rules, engine._read_state(self.response_state), now)
            kept, shown = [], []
            for action in ACTIONS:
                if action not in playbook.actions:
                    continue
                for value in sorted({v for s in signals for v in engine._targets(action, s, None) or ()}):
                    if action == 'suspend_process' and not engine.PROCESS_ID.fullmatch(value):
                        continue             # one process named with its start time, never every copy of a program
                    if len(kept) == MAX_TARGETS:
                        break
                    signal, _plan, stops = self._plan(rules, playbook, guards, signals, action, value, now)
                    if signal is None:
                        continue
                    name = f't{len(kept) + 1}'
                    kept.append(dict(id=name, value=value, actions=[action]))
                    shown.append(dict(id=name, kind=KINDS[action], action=action, available=stops is None,
                                      stopped_by=stops, last_seen=self._time(signal.observed_at),
                                      findings=[i for i, s in enumerate(signals, 1)
                                                if value in engine._targets(action, s, None)]))
            identifier = 'case-' + secrets.token_hex(8)
            state['cases'][identifier] = dict(incident=incident, created_at=_iso(now), targets=kept)
            _write(self.state, state)
        return dict(schema=CASE_SCHEMA, status='ok', case=identifier, incident=incident, created_at=_iso(now),
                    expires_at=_iso(now + timedelta(minutes=rules.max_observation_age_minutes)),
                    findings=[dict(id=i, rule=self._rule(s), severity=s.severity,
                                   source=s.source if s.source in engine.SOURCES else 'other',
                                   seen=self._time(s.observed_at)) for i, s in enumerate(signals, 1)],
                    targets=shown, reasons=list(REASONS),
                    note='A request waits for the owner. It is not carried out by asking.')

    def request(self, raw):
        """Admit one request, or refuse it with a fixed code. Admission is not approval."""
        now = self.clock()
        with _Lock(self.state):
            state = _read(self.state)
            hour_ago = now - timedelta(hours=1)
            state['attempts'] = [at for at in state['attempts'] if hour_ago <= support.moment(at) <= now]
            try:
                if not state['enabled']:
                    raise Refused('GUARDIAN_OFF')
                if len(state['attempts']) >= MAX_ATTEMPTS_PER_HOUR:
                    raise Refused('TOO_MANY_REQUESTS')
                state['attempts'].append(_iso(now))
                identifier, record = self._admit(raw, state, now)
            except Refused as exc:
                if exc.code not in ('GUARDIAN_OFF', 'TOO_MANY_REQUESTS'):    # a flood writes no audit lines
                    _write(self.state, state)
                    self._log('refused', now, code=exc.code)
                return dict(schema=REPLY_SCHEMA, status='refused', code=exc.code)
            state['requests'][identifier] = record
            _write(self.state, state)
            self._log('requested', now, request=identifier, case=record['case'], incident=record['incident'],
                      action=record['action'], target=record['target'], reason=record['reason'])
        return dict(schema=REPLY_SCHEMA, status='waiting_for_owner', request=identifier)

    def _admit(self, raw, state, now):
        if isinstance(raw, str):
            raw = raw.encode('utf-8', 'surrogatepass')
        if len(raw) > MAX_REQUEST_BYTES:
            raise Refused('REQUEST_TOO_LARGE')
        try:
            item = json.loads(raw.decode('utf-8'), object_pairs_hook=_pairs)
        except (ValueError, RecursionError):
            raise Refused('NOT_A_REQUEST') from None
        if type(item) is not dict or set(item) != {'schema', 'case', 'action', 'target', 'reason'} \
                or any(type(value) is not str for value in item.values()) or item['schema'] != REQUEST_SCHEMA:
            raise Refused('NOT_A_REQUEST')
        if item['action'] not in ACTIONS:
            raise Refused('ACTION_NOT_ALLOWED')
        if item['reason'] not in REASONS:
            raise Refused('UNKNOWN_REASON')
        case = state['cases'].get(item['case']) if _CASE.fullmatch(item['case']) else None
        if case is None:
            raise Refused('UNKNOWN_CASE')
        rules, playbook = self._rules()
        max_age = timedelta(minutes=rules.max_observation_age_minutes)
        if not timedelta(0) <= now - support.moment(case['created_at']) <= max_age:
            raise Refused('CASE_EXPIRED')
        target = next((t for t in case['targets'] if t['id'] == item['target']), None) \
            if _TARGET.fullmatch(item['target']) else None
        if target is None:
            raise Refused('UNKNOWN_TARGET')
        if item['action'] not in target['actions'] or item['action'] not in playbook.actions:
            raise Refused('ACTION_NOT_ALLOWED')
        same = [r for r in state['requests'].values() if (r['action'], r['value']) == (item['action'], target['value'])
                and timedelta(0) <= now - support.moment(r['created_at']) < timedelta(hours=OPEN_HOURS)]
        if any(r['status'] == 'denied' for r in same):
            raise Refused('OWNER_SAID_NO')
        if any(self._waiting(r, state, now, max_age) or (r['status'] == 'approved' and r['epoch'] == state['epoch']
               and now - support.moment(r['created_at']) <= 2 * max_age) for r in same):
            raise Refused('ALREADY_REQUESTED')
        if sum(self._waiting(r, state, now, max_age) for r in state['requests'].values()) >= MAX_WAITING:
            raise Refused('TOO_MANY_WAITING')
        signals = self._open(now).get(case['incident'], [])
        guards = self._guards(rules, engine._read_state(self.response_state), now)
        _signal, plan, stops = self._plan(rules, playbook, guards, signals, item['action'], target['value'], now)
        if stops:
            raise Refused(stops)
        identifier = 'req-' + secrets.token_hex(8)
        record = dict(case=item['case'], incident=case['incident'], action=item['action'], target=item['target'],
                      value=target['value'], reason=item['reason'], status='waiting', epoch=state['epoch'],
                      created_at=_iso(now), policy_sha256=rules.digest, minutes=plan.get('minutes'))
        record['code'] = self._code(identifier, record)
        return identifier, record

    @staticmethod
    def _waiting(record, state, now, max_age):
        return (record['status'] == 'waiting' and record['epoch'] == state['epoch']
                and timedelta(0) <= now - support.moment(record['created_at']) <= max_age)

    @staticmethod
    def _code(identifier, record):
        """What the owner confirms: it changes with the action, the target, how long, the incident and the policy."""
        covered = [identifier, record['incident'], record['action'], record['value'], record.get('minutes'),
                   record['policy_sha256'], record['epoch']]
        return hashlib.sha256(json.dumps(covered).encode()).hexdigest()[:12]

    def outcome(self, identifier):
        """What became of one request, without saying what its target is."""
        from . import enforcement
        now = self.clock()
        state = _read(self.state)
        record = state['requests'].get(identifier) if type(identifier) is str and _REQUEST.fullmatch(identifier) else None
        if record is None:
            raise Refused('UNKNOWN_REQUEST')
        status = record['status']
        if status == 'waiting' and not self._waiting(record, state, now, self._max_age()):
            status = 'expired' if record['epoch'] == state['epoch'] else 'withdrawn'
        elif status == 'approved':
            done = [e for e in enforcement.entries(self.journal)
                    if type(e) is dict and e.get('signal_key') == f'guardian:{identifier}' and 'undo_of' not in e]
            if done:
                status = {'applied': 'applied', 'failed': 'failed'}.get(done[-1].get('status'), 'outcome_unknown')
                if status == 'applied' and done[-1].get('id') not in {
                        e.get('id') for e in enforcement.active(self.journal, now)}:
                    status = 'ended'
            elif record['epoch'] != state['epoch']:
                status = 'withdrawn'
            elif now - support.moment(record['created_at']) > 2 * self._max_age():
                status = 'not_carried_out'
        return dict(schema=REPLY_SCHEMA, status=status, request=identifier, action=record['action'],
                    target=record['target'])

    def _max_age(self):
        return timedelta(minutes=engine.load_policy(self.policy).max_observation_age_minutes)

    # -------------------------------------------------------------- the owner's side

    def untold(self, destinations):
        """For each alert destination by name, the waiting requests it has not accepted a notice of: {name: requests,
        when the last was asked, and when the first expires}. What they target is left out: an attacker may have
        written that."""
        now = self.clock()
        state = _read(self.state)
        if not state['enabled']:
            return {}
        max_age = self._max_age()
        waiting = [(i, r) for i, r in state['requests'].items() if self._waiting(r, state, now, max_age)]
        found = {}
        for name in destinations:
            fresh = [(i, r) for i, r in waiting if name not in self._told(r)]
            if fresh:
                found[name] = dict(requests=[i for i, _ in fresh], asked_at=max(r['created_at'] for _, r in fresh),
                                   until=_iso(min(support.moment(r['created_at']) for _, r in fresh) + max_age))
        return found

    def told(self, accepted):
        """Record which destination accepted a notice of which requests: {name: [id]}."""
        with _Lock(self.state):
            state = _read(self.state)
            for name, identifiers in accepted.items():
                for record in (state['requests'][i] for i in identifiers if i in state['requests']):
                    record['told'] = sorted({*self._told(record), name})
            _write(self.state, state)

    @staticmethod
    def _told(record):
        told = record.get('told')
        return [name for name in told if type(name) is str] if type(told) is list else []

    def enable(self):
        now = self.clock()
        self._rules()
        with _Lock(self.state):
            state = _read(self.state)
            if not state['enabled']:
                state.update(enabled=True, epoch=secrets.token_hex(8))
                _write(self.state, state)
                self._log('enabled', now)
        return dict(action='enable', enabled=True,
                    note='An assistant may now ask. Nothing is carried out until you approve each request and '
                         f'enforce.toml lists the action and "{PLAYBOOK}". For an alert when one asks, set up alerts '
                         'and run `megalodon schedule install --yes --only guardian-notify`.')

    def disable(self, *, via='terminal'):
        """Stop at once. Works with a missing or invalid policy, and starts over from an unreadable state."""
        now = self.clock()
        with _Lock(self.state):
            try:
                state = _read(self.state)
            except GuardianError:
                state = _empty()
            state.update(enabled=False, epoch=secrets.token_hex(8))
            _write(self.state, state)
            self._log('disabled', now, via=via)
        return dict(action='disable', enabled=False,
                    note='Requests are off, and approved ones not yet carried out are withdrawn. What was already '
                         'carried out stays until `megalodon enforce undo ID`.')

    def status(self):
        state = _read(self.state)
        waiting, problem = [], None
        try:
            self._rules()
            now, max_age = self.clock(), self._max_age()
            waiting = [self._view(i, r) for i, r in state['requests'].items() if self._waiting(r, state, now, max_age)]
        except ValueError as exc:
            problem = str(exc)
        return dict(enabled=state['enabled'], waiting=waiting, state=str(self.state), audit=str(self.audit),
                    **(dict(problem=problem) if problem else {}))

    @staticmethod
    def _view(identifier, record):
        return dict(request=identifier, action=record['action'], target=record['value'], minutes=record.get('minutes'),
                    reason=record['reason'], incident=record['incident'], asked_at=record['created_at'])

    def show(self, identifier):
        """The exact action, target and duration, the finding behind it, and the code that approves it."""
        now = self.clock()
        state = _read(self.state)
        record = self._own(state, identifier)
        rules, playbook = self._rules()
        guards = self._guards(rules, engine._read_state(self.response_state), now)
        finding, stops = self._evidence(rules, playbook, guards, self._open(now).get(record['incident'], []), record, now)
        waiting = self._waiting(record, state, now, timedelta(minutes=rules.max_observation_age_minutes))
        view = dict(self._view(identifier, record), status=self.outcome(identifier)['status'],
                    effect=engine.ACTIONS[record['action']]['effect'], undo='megalodon enforce undo ID',
                    finding=finding)
        if waiting and not stops:
            view['approve'] = f'megalodon guardian approve {identifier} --code {record["code"]}'
        elif waiting:
            view['cannot_approve'] = stops
        return view

    def _evidence(self, rules, playbook, guards, signals, record, now):
        """The finding behind a request as it is now, and the code of what stops its approval, if anything."""
        signal, plan, stops = self._plan(rules, playbook, guards, signals, record['action'], record['value'], now)
        if not stops and (rules.digest != record['policy_sha256'] or plan.get('minutes') != record.get('minutes')):
            stops = 'POLICY_CHANGED'
        return signal and dict(rule_id=signal.rule_id, severity=signal.severity, source=signal.source,
                               summary=signal.summary, last_seen=signal.observed_at), stops

    def board(self, recent=8):
        """Everything the owner's screen shows, from one read: requests waiting, and what became of the last few.

        `code` is there only while the request can be approved. Text in it may have been written by an attacker.
        """
        from . import enforcement
        now = self.clock()
        state = _read(self.state)
        if not state['enabled']:
            return dict(enabled=False, waiting=[], recent=[])
        rules, playbook = self._rules()
        max_age = timedelta(minutes=rules.max_observation_age_minutes)
        guards = self._guards(rules, engine._read_state(self.response_state), now)
        requests = sorted(state['requests'].items(), key=lambda item: item[1]['created_at'], reverse=True)
        open_now, waiting, past = None, [], []
        for identifier, record in requests:
            if self._waiting(record, state, now, max_age):
                open_now = self._open(now) if open_now is None else open_now
                finding, stops = self._evidence(rules, playbook, guards, open_now.get(record['incident'], []), record,
                                                now)
                waiting.append(dict(self._view(identifier, record), finding=finding, stops=stops,
                                    code=None if stops else record['code'],
                                    expires_at=_iso(support.moment(record['created_at']) + max_age)))
            elif len(past) < recent and now - support.moment(record['created_at']) <= timedelta(hours=OPEN_HOURS):
                past.append((identifier, record))
        done = {e['signal_key']: e.get('id') for e in enforcement.entries(self.journal)
                if type(e) is dict and type(e.get('signal_key')) is str and 'undo_of' not in e} if past else {}
        rows = []
        for identifier, record in past:
            status = self.outcome(identifier)['status']
            rows.append(dict(self._view(identifier, record), status=status,
                             undo=done.get(f'guardian:{identifier}') if status == 'applied' else None))
        return dict(enabled=True, waiting=waiting, recent=rows, policy_sha256=rules.digest)

    @staticmethod
    def _own(state, identifier):
        record = state['requests'].get(identifier)
        if record is None:
            raise GuardianError(f'no guardian request {identifier!r}; `megalodon guardian status` lists those waiting')
        return record

    def deny(self, identifier, *, via='terminal'):
        now = self.clock()
        with _Lock(self.state):
            state = _read(self.state)
            record = self._own(state, identifier)
            if record['status'] != 'waiting':
                raise GuardianError(f'{identifier} is already {record["status"]}; '
                                    '`megalodon guardian disable` withdraws approved requests')
            record['status'] = 'denied'
            _write(self.state, state)
            self._log('denied', now, request=identifier, via=via)
        return dict(action='deny', request=identifier, note='The same request is refused for a day.')

    def approve(self, identifier, code, *, via='terminal'):
        """Approve one exact request: check it against the evidence as it is now, and hand it to enforcement."""
        # The response engine's lock first, then this one's: a pass deciding at the same moment keeps its counts.
        with engine._StateLock(self.response_state), _Lock(self.state):
            now = self.clock()
            state = _read(self.state)
            record = self._own(state, identifier)
            rules, playbook = self._rules()
            if not state['enabled']:
                raise GuardianError('guardian requests are off')
            if record['status'] != 'waiting':
                raise GuardianError(f'{identifier} is already {record["status"]}')
            if not self._waiting(record, state, now, timedelta(minutes=rules.max_observation_age_minutes)):
                raise GuardianError(f'{identifier} is no longer waiting: it expired, or requests were turned off since')
            if not isinstance(code, str) or not hmac.compare_digest(code.encode(), record['code'].encode()) \
                    or self._code(identifier, record) != record['code']:
                raise GuardianError(f'that is not the code for {identifier}; read `megalodon guardian show {identifier}`')
            if rules.digest != record['policy_sha256']:
                raise GuardianError('the response policy changed since this was asked for; it has to be asked again')
            response_state = engine._read_state(self.response_state)
            guards = self._guards(rules, response_state, now)
            signal, plan, stops = self._plan(rules, playbook, guards, self._open(now).get(record['incident'], []),
                                             record['action'], record['value'], now)
            if stops:
                raise GuardianError(f'{identifier} can no longer be approved: {stops}')
            if plan.get('minutes') != record.get('minutes'):
                raise GuardianError('how long it would last changed; it has to be asked again')
            decision = dict(
                schema=engine.SCHEMA, decided_at=_iso(now), mode='shadow', policy_sha256=rules.digest,
                playbook=PLAYBOOK, signal=dict(signal.to_dict(), key=f'guardian:{identifier}'),
                incident=dict(id=record['incident'], sources=[signal.source], signals=1,
                              corroborated=playbook.require_corroboration),
                actions=[plan], carried_out=False, approval=dict(request=identifier, code=record['code']))
            # Saved as approved before it is handed over: a crash in between loses the action, never repeats it.
            record.update(status='approved', approved_at=_iso(now))
            _write(self.state, state)
            self._log('approved', now, request=identifier, action=record['action'], via=via)
            engine._finish_unwritten(response_state, self.ledger)
            guards.count(record['action'], record['value'])
            engine._atomic_write(self.response_state, json.dumps(response_state, sort_keys=True).encode())
            engine._append_ledger(self.ledger, [decision])
        return dict(action='approve', request=identifier,
                    note='Handed to enforcement: the next `megalodon enforce run` (every minute when scheduled) carries '
                         'it out if enforce.toml allows it. `megalodon enforce list` then shows the undo ID.')


def _read_call(fd, seconds):
    """One line, or everything up to the end of input. A caller that stalls or sends too much gets nothing."""
    data, deadline = b'', time.monotonic() + seconds
    while b'\n' not in data:
        left = deadline - time.monotonic()
        if left <= 0 or not select.select([fd], [], [], left)[0]:
            raise Refused('TOO_SLOW')
        chunk = os.read(fd, MAX_CALL_BYTES + 1 - len(data))
        data += chunk
        if len(data) > MAX_CALL_BYTES:
            raise Refused('REQUEST_TOO_LARGE')
        if not chunk:
            break
    line, _newline, rest = data.partition(b'\n')
    if rest.strip():
        raise Refused('NOT_A_REQUEST')
    return line


def intake(desk, fd, *, seconds=CALL_SECONDS):
    """Answer one call from an assistant on another machine: the only entry point such a connection needs.

    The call is one JSON object on `fd`. Four calls exist and none of them is the owner's. Every answer is a fixed
    shape: no error text, path or address of this machine is in it.
    """
    try:
        try:
            item = json.loads(_read_call(fd, seconds).decode('utf-8'), object_pairs_hook=_pairs)
        except Refused:
            raise
        except (ValueError, RecursionError):
            raise Refused('NOT_A_REQUEST') from None
        if type(item) is not dict or item.get('schema') != CALL_SCHEMA or type(item.get('call')) is not str:
            raise Refused('NOT_A_REQUEST')
        call = item['call']
        fields = dict(incidents=set(), case={'incident'}, request={'request'}, outcome={'request'}).get(call)
        if fields is None or set(item) != {'schema', 'call'} | fields:
            raise Refused('NOT_A_REQUEST')
        if call == 'incidents':
            return desk.incidents()
        if call == 'case':
            return desk.case(item['incident'])
        if call == 'outcome':
            return desk.outcome(item['request'])
        return desk.request(json.dumps(item['request']))
    except Refused as exc:
        return dict(schema=REPLY_SCHEMA, status='refused', code=exc.code)
    except RecursionError:
        return dict(schema=REPLY_SCHEMA, status='refused', code='NOT_A_REQUEST')
    except (ValueError, OSError):       # what went wrong can name local files: the owner sees it in `status`
        return dict(schema=REPLY_SCHEMA, status='refused', code='UNAVAILABLE')


def refusal(decision, plan, path):
    """Enforcement's own question before it carries out a guardian decision: why not, or None.

    Reads the guardian's state again, so a decision line without an approval on record, or one withdrawn since, is
    never carried out.
    """
    try:
        state = _read(Path(path))
    except (ValueError, OSError):
        return 'the guardian state could not be read'
    approval = decision.get('approval')
    identifier = approval.get('request') if isinstance(approval, dict) else None
    record = state['requests'].get(identifier) if isinstance(identifier, str) else None
    if not state['enabled']:
        return 'guardian requests are off'
    if record is None or record['status'] != 'approved' or record['epoch'] != state['epoch']:
        return 'no approval for this guardian request is in force'
    if plan.get('action') not in ACTIONS or len(decision.get('actions', [])) != 1 \
            or (plan.get('action'), plan.get('target'), plan.get('minutes')) \
            != (record['action'], record['value'], record.get('minutes')) \
            or decision['signal'].get('key') != f'guardian:{identifier}' \
            or decision.get('decided_at') != record.get('approved_at') \
            or decision.get('policy_sha256') != record['policy_sha256'] \
            or approval.get('code') != record['code'] or Guardian._code(identifier, record) != record['code']:
        return 'the decision is not the guardian request the owner approved'
    return None
