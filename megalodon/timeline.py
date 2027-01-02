"""Incident timeline: one incident's findings, decisions and actions, in the order they happened.

Every scheduled check feeds the response engine, which ties findings that share an address, process, file,
port, persistence location or account into incidents. `megalodon timeline` reads what the engine and enforcement
recorded and tells each incident as one story:

* **findings**, from every check, with what each one named;
* **decisions**: the playbook that matched, and each action it would take or why a guard refused it;
* **actions** carried out by enforcement, refused or failed, the evidence bundles it collected, and undos.

It can also follow one address, process, file or account across every incident.

Read-only. It reads the mode-600 files the engine and enforcement write: the observation log and the shadow
ledger beside it, and the enforcement journal. Their rotated copies (`.1`) are read too, so older history is
kept for as long as they are.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import functools
import hashlib
import html
import json
import os
from pathlib import Path
import re
import stat
import tempfile

from . import break_in_steps
from . import response_engine as engine
from . import response_passes

SCHEMA = 'megalodon-timeline-v1'
RANK = ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO')
MAX_EVENTS = 5000
# Records are stamped with when their pass or run began and written when it ends, by writers that run side by side
# (the response pass, enforcement, the live watches): one can be written after a later one was sent. A push keeps
# the identities of what it sent this far back from the latest, and sends what it finds there that it has not sent.
LATE = timedelta(hours=1)


class TimelineError(ValueError):
    pass


def _now():
    return datetime.now(timezone.utc)


def _parse(text):
    """A time, in UTC when it gives no offset, as `_happened_at` reads one,, or None."""
    try:
        moment = datetime.fromisoformat(str(text).replace('Z', '+00:00'))
    except ValueError:
        return None
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


def _utc(moment):
    """A parsed time in UTC, or None where UTC has no such day: 0001-01-01T00:00+05:00 is still in year 0."""
    try:
        return moment.astimezone(timezone.utc)
    except OverflowError:
        return None


def _stamp(moment):
    """A UTC time as records give it. The year has four digits: strftime writes year 999 as '999', which no reader
    takes back."""
    return f'{moment.year:04d}' + moment.strftime('-%m-%dT%H:%M:%SZ')


def _lines(path):
    """Every line of an owner-only file, read as a stream: the enforcement journal is not rotated and grows."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise engine.ResponseError(f'{path} must be a mode-600 file owned by you')
        stream = os.fdopen(fd, 'rb')
    except BaseException:
        os.close(fd)
        raise
    with stream:
        for line in stream:
            yield line


def _records(path):
    """The JSON records of a private log and its rotated copy, oldest first; [] when neither exists."""
    path = Path(path).expanduser()
    out = []
    # A folder with no name (. or /) has no rotated copy beside it.
    for candidate in ((path.with_name(path.name + '.1'), path) if path.name else (path,)):
        if not candidate.exists():
            continue
        for line in _lines(candidate):
            try:
                record = json.loads(line)
            except ValueError:
                continue
            if isinstance(record, dict):
                out.append(record)
    return out


def _severity(value):
    return value if value in RANK else 'INFO'


def _entity_keys(entities):
    """'kind:value' for each entity, with a peer counted as the address it is."""
    return {f"{'address' if kind == 'peer' else kind}:{value}" for kind, values in (entities or {}).items()
            for value in values}


def _service(signal):
    """The attacked service a finding names, when it names one, and whether it is one half of a call home."""
    name = signal.get('service')
    return ({'service': name} if isinstance(name, str) and name else {}) | (
        {'category': 'call-home'} if signal.get('category') == 'call-home' else {})


def events(*, ledger=engine.DEFAULT_LEDGER, observations=None, journal=None):
    """Every recorded event, oldest first, each with the incident it belongs to."""
    return _load(ledger=ledger, observations=observations, journal=journal)[0]


def _load(*, ledger=engine.DEFAULT_LEDGER, observations=None, journal=None):
    """(events, final): the events, and a function giving the incident an incident ID was merged into."""
    from . import enforcement
    observations = observations or engine.observations_path(ledger)
    journal = journal or enforcement.DEFAULT_JOURNAL
    observed, decided, enforced = _records(observations), _records(ledger), _records(journal)
    # Incidents merged later keep one story: every ID leads to the incident it ended up in.
    merged_into = {r['merged']: r['incident'] for r in observed if r.get('kind') == 'merge' and r.get('merged')}

    def final(identifier):
        seen = set()
        while identifier in merged_into and identifier not in seen:
            seen.add(identifier)
            identifier = merged_into[identifier]
        return identifier

    out, found = [], set()
    for record in observed:
        if record.get('kind') != 'finding' or not isinstance(record.get('signal'), dict):
            continue
        signal = record['signal']
        found.add((final(record.get('incident')), signal.get('key')))
        out.append(dict(at=record.get('at'), kind='finding', incident=final(record.get('incident')),
                        source=signal.get('source'), rule_id=signal.get('rule_id'),
                        severity=_severity(signal.get('severity')), summary=signal.get('summary', ''),
                        observed_at=signal.get('observed_at'), entities=signal.get('entities') or {},
                        key=signal.get('key'), **({'gone': record['gone']} if record.get('gone') else {}),
                        **_service(signal)))
    decisions = {}
    for record in decided:
        signal, incident = record.get('signal') or {}, final((record.get('incident') or {}).get('id'))
        # A ledger written before the observation log still tells its findings.
        if (incident, signal.get('key')) not in found:
            found.add((incident, signal.get('key')))
            out.append(dict(at=record.get('decided_at'), kind='finding', incident=incident,
                            source=signal.get('source'), rule_id=signal.get('rule_id'),
                            severity=_severity(signal.get('severity')), summary=signal.get('summary', ''),
                            observed_at=signal.get('observed_at'), entities=signal.get('entities') or {},
                            key=signal.get('key'), **_service(signal)))
        # Older journals are matched to decisions by when, which rule and playbook, and which action on what.
        for plan in record.get('actions', []):
            key = (record.get('decided_at'), signal.get('rule_id'), record.get('playbook'), plan.get('action'),
                   plan.get('target'))
            decisions.setdefault(key, set()).add(incident)
        out.append(dict(at=record.get('decided_at'), kind='decision', incident=incident,
                        playbook=record.get('playbook'), rule_id=signal.get('rule_id'),
                        severity=_severity(signal.get('severity')), entities=signal.get('entities') or {},
                        corroborated=(record.get('incident') or {}).get('corroborated'),
                        actions=[dict(action=a.get('action'), target=a.get('target'), status=a.get('status'),
                                      guard=a.get('guard')) for a in record.get('actions', [])]))
    applied = {}
    for record in enforced:
        incident = final(record.get('incident')) if record.get('incident') else None
        if record.get('status') == 'undone':
            incident = incident or applied.get(record.get('undo_of'))
            out.append(dict(at=record.get('at'), kind='undo', incident=incident, action=record.get('action'),
                            target=record.get('target'), undo_of=record.get('undo_of'),
                            **({'expired': True} if record.get('reason') == 'expired' else {})))
            continue
        # A journal written before records carried their incident is matched to its decision. A match that two
        # incidents share is left unassigned rather than given to either: it still shows in --entity views.
        if not incident:
            matched = decisions.get((record.get('decided_at'), record.get('rule_id'), record.get('playbook'),
                                     record.get('action'), record.get('target')), set())
            incident = next(iter(matched)) if len(matched) == 1 else None
        applied[record.get('id')] = incident
        event = dict(at=record.get('at'), kind='action', incident=incident, action=record.get('action'),
                     target=record.get('target'), status=record.get('status'), reason=record.get('reason'),
                     playbook=record.get('playbook'), rule_id=record.get('rule_id'), id=record.get('id'))
        undo = record.get('undo') if isinstance(record.get('undo'), dict) else {}
        if record.get('action') == 'collect_evidence':
            event['evidence'] = [b for b in [undo.get('bundle'), *(undo.get('memory') or [])] if b]
        out.append(event)
    order = {'finding': 0, 'decision': 1, 'action': 2, 'undo': 3}
    out.sort(key=lambda e: (_parse(e.get('at')) or datetime.min.replace(tzinfo=timezone.utc),
                            order.get(e['kind'], 9)))
    return out, final


# A target's raw value is not namespaced by kind (an account and a process can both be named "admin"), so
# matching it to a queried entity must also check that the action which carried it belongs to that entity's
# kind family - never on the value alone. 'process' and 'address' cover a second, differently-shaped target
# format the same family also uses (see PROCESS_ID and NAMESPACE_ADDRESS above).
_ENTITY_KIND_FAMILIES = {'process': {'process', 'process_id'}, 'address': {'address', 'peer', 'namespace_address'}}


def _action_entity_kinds(action):
    entity = (engine.ACTIONS.get(action) or {}).get('entity')
    return _ENTITY_KIND_FAMILIES.get(entity, {entity} if entity else set())


def _matches(event, entity):
    if entity in _entity_keys(event.get('entities')):
        return True
    kind, _, value = entity.partition(':')
    if not value:
        return False

    def hit(action, target):
        return target == value and kind in _action_entity_kinds(action)

    return hit(event.get('action'), event.get('target')) or any(
        hit(a.get('action'), a.get('target')) for a in event.get('actions', []))


def summarize(identifier, items):
    """One incident at a glance: when, how bad, which checks saw it, what it involved and what was done."""
    findings = [e for e in items if e['kind'] == 'finding']
    times = [t for t in (_parse(e.get('at')) for e in items) if t]
    # It began when its first finding happened, which can be before the response engine read it; never after.
    times += [t for t in (_happened_at(e) for e in findings) if t]
    entities = {}
    for event in findings:
        for key in _entity_keys(event.get('entities')):
            kind, _, value = key.partition(':')
            entities.setdefault(kind, set()).add(value)
    done = [e for e in items if e['kind'] == 'action' and e.get('status') == 'applied']
    # A finding piped in can give its time with any offset (09:49+02:00 is 07:49Z): told in UTC, as the Z says. One
    # that UTC cannot tell, received from a machine, is left out like one that does not parse, not the end of the view.
    times = [t for t in map(_utc, times) if t]
    return dict(incident=identifier,
                first=_stamp(min(times)) if times else None,
                last=_stamp(max(times)) if times else None,
                severity=min((e['severity'] for e in findings), key=RANK.index, default='INFO'),
                sources=sorted({e['source'] for e in findings if e.get('source')}),
                rules=sorted({e['rule_id'] for e in findings if e.get('rule_id')}),
                findings=len(findings), decisions=sum(1 for e in items if e['kind'] == 'decision'),
                actions_applied=len(done), undone=sum(1 for e in items if e['kind'] == 'undo'),
                evidence=[b for e in done for b in e.get('evidence', [])],
                entities={kind: sorted(values)[:20] for kind, values in sorted(entities.items())})


def _weaknesses(rows, grouped, now, vulns=None):
    """Give each incident what the last `vulns` check said about the service it attacked: for the reader only."""
    from . import attack_weakness
    known = attack_weakness.load(now, record=vulns) if rows else None
    for row in rows:
        row['weakness'] = known.of([e for e in grouped[row['incident']] if e['kind'] == 'finding'])


def _stages(rows, grouped, every, now, paths):
    """Give each incident how far its attack has got, and what was looking for the rest: for the reader only."""
    from . import attack_stage
    if not rows:
        return
    ledger = Path(paths.get('ledger') or engine.DEFAULT_LEDGER).expanduser()
    watch = attack_stage.load(now, state_path=_state_path(ledger))
    try:
        nearby = attack_stage.nearby(e for e in every if e['kind'] == 'finding')
        for row in rows:
            row['stage'] = attack_stage.of([e for e in grouped[row['incident']] if e['kind'] == 'finding'], watch)
            row['stage']['near'] = nearby.get(row['incident'], [])
    finally:
        watch.close()


def _returns(rows, every):
    """Give each incident what links it to an earlier one: for the reader only."""
    from . import incident_returns
    if not rows:
        return
    found = incident_returns.links(every, exclude=engine._protected_addresses())
    for row in rows:
        row['returns'] = found.get(row['incident'], dict(links=[], together=None))


def _state_path(ledger):
    """The engine's state: beside the ledger, or its own default for the default ledger."""
    default = Path(engine.DEFAULT_STATE).expanduser()
    beside = ledger.with_name(default.name) if ledger.name else default
    return beside if beside.exists() or ledger != Path(engine.DEFAULT_LEDGER).expanduser() else default


def incidents(*, hours=168, now=None, clock=None, vulns=None, **paths):
    """Incidents with activity in the last `hours`, worst first; of one severity, those whose attacked service has a
    security fix waiting first, then the most recent. With `clock` (a function giving the clock quality at a recorded
    time), each carries the worst quality among its events' times. `vulns` is the kept `vulns` record, read here when
    not given."""
    now = now or _now()
    cutoff = now - timedelta(hours=hours)
    grouped, every = {}, events(**paths)
    for event in every:
        if event.get('incident'):
            grouped.setdefault(event['incident'], []).append(event)
    rows = [summarize(i, items) for i, items in grouped.items()]
    rows = [r for r in rows if r['last'] and _parse(r['last']) >= cutoff]
    if clock is not None:
        from .clock_quality import worst
        for row in rows:
            row['clock_quality'] = worst(clock(e.get('at')) for e in grouped[row['incident']])
    _weaknesses(rows, grouped, now, vulns)
    _stages(rows, grouped, every, now, paths)
    _returns(rows, every)
    from .attack_weakness import order
    rows.sort(key=lambda r: r['last'], reverse=True)
    rows.sort(key=lambda r: order(r['weakness']))
    rows.sort(key=lambda r: RANK.index(r['severity']))
    return dict(schema=SCHEMA, action='list', hours=hours, incidents=rows, **watched(now, hours, **paths))


def watched(now, hours, **paths):
    """Whether the engine gathers incidents here, and how much of the last `hours` it looked at."""
    # With no observation log, ledger or pass state, the engine has never run here: no incidents is not the
    # all-clear it would read as, since only the engine gathers findings into incidents. A pass that found
    # nothing writes only its state.
    ledger = Path(paths.get('ledger') or engine.DEFAULT_LEDGER).expanduser()
    state = Path(engine.DEFAULT_STATE)
    written = (ledger, Path(paths.get('observations') or engine.observations_path(ledger)).expanduser(),
               state.expanduser(), ledger.with_name(state.name))
    recording = any(p.exists() or p.with_name(p.name + '.1').exists() for p in written)
    return dict(recording=recording, **(_passes(_state_path(ledger), now, hours) if recording else {}))


def _passes(path, now, hours):
    """How much of the last `hours` the engine looked at, from its state."""
    try:
        seen = response_passes.view(engine._read_state(path), now, hours)
    except (engine.ResponseError, OSError) as exc:
        return dict(passes=None, passes_note=[f'Whether the response engine looked during that time cannot be read: '
                                              f'{exc}.'])
    return dict(passes=seen, passes_note=response_passes.sentences(seen, now, hours))


def entity_key(entity):
    """KIND:VALUE as the timeline keys it (a peer is the address it is), or TimelineError naming the kinds."""
    kind, colon, value = entity.partition(':')
    kind = kind.strip().lower()
    kinds = sorted(set(engine.ENTITY_KINDS) - {'peer'})
    if not colon or not value or kind not in engine.ENTITY_KINDS:
        raise TimelineError(f'an entity is KIND:VALUE, such as address:203.0.113.7 or file:/tmp/x; '
                            f'KIND is one of {", ".join(kinds)}')
    return f"{'address' if kind == 'peer' else kind}:{value}"


def show(incident=None, *, entity=None, now=None, **paths):
    """The events of one incident, or of every incident that involved one entity."""
    if not incident and not entity:
        raise TimelineError('give an incident ID, or --entity KIND:VALUE such as address:203.0.113.7')
    if incident and entity:
        raise TimelineError('give an incident ID or --entity, not both')
    entity = entity_key(entity) if entity else None
    every, final = _load(**paths)
    if incident:
        incident = final(incident)        # an incident merged into another is told as part of it
        chosen = [e for e in every if e.get('incident') == incident]
        if not chosen:
            prefix = [i for i in {e.get('incident') for e in every} if i and i.startswith(incident)]
            if len(prefix) == 1:
                incident, chosen = prefix[0], [e for e in every if e.get('incident') == prefix[0]]
        if not chosen:
            raise TimelineError(f'no incident {incident} was recorded')
    else:
        involved = {e.get('incident') for e in every if _matches(e, entity)}
        chosen = [e for e in every if (e.get('incident') in involved and e.get('incident'))
                  or _matches(e, entity)]
        if not chosen:
            raise TimelineError(f'nothing recorded involves {entity}')
    chosen = chosen[-MAX_EVENTS:]
    ids = sorted({e['incident'] for e in chosen if e.get('incident')})
    grouped = {i: [e for e in chosen if e.get('incident') == i] for i in ids}
    rows = [summarize(i, items) for i, items in grouped.items()]
    _weaknesses(rows, grouped, now or _now())
    _stages(rows, grouped, every, now or _now(), paths)
    _returns(rows, every)
    return dict(schema=SCHEMA, action='show', incident=incident, entity=entity,
                incidents=rows,
                events=chosen, truncated=len(chosen) == MAX_EVENTS)


def label_clock(result, log=None):
    """`result` from `show`, with each event labelled by the clock quality at the time it was recorded, from the
    log `megalodon clock check` keeps. An event recorded while the clock was not synchronized, around a step, or
    in a span no clock check covered says so; its recorded time is kept as it was. Without a log, nothing is
    labelled and the result says the clock quality was not recorded."""
    from . import clock_quality
    try:
        intervals = clock_quality.read_intervals(log or clock_quality.DEFAULT_LOG)
    except (clock_quality.ClockError, OSError):
        intervals = None
    if intervals is None:
        result['clock_quality'] = 'not recorded: run `megalodon clock check` on a schedule to label event times'
        return result
    counts, label = {}, clock_quality.labeller(intervals)
    for event in result.get('events', ()):
        moment = _parse(event.get('at'))
        quality = label(moment.timestamp()) if moment else 'unknown'
        event['clock_quality'] = quality
        counts[quality] = counts.get(quality, 0) + 1
    result['clock_quality'] = counts
    return result


# ------------------------------------------------------------------ text and HTML

def _count(number, noun):
    return f'{number} {noun}' + ('' if number == 1 else 's')


def _happened_at(event):
    """When a finding itself says it happened, a minute or more before the response engine read it: a detection
    read hours late, or an old store read for the first time. None when that is not so, or cannot be read."""
    observed, at = _parse(event.get('observed_at')), _parse(event.get('at'))
    if observed is None or at is None:
        return None
    observed, at = (t if t.tzinfo else t.replace(tzinfo=timezone.utc) for t in (observed, at))
    return observed if (at - observed).total_seconds() >= 60 else None


def _happened(event):
    observed = _happened_at(event)
    observed = observed and _utc(observed)
    return f' (happened {_stamp(observed)})' if observed else ''


def _line(event):
    kind = event['kind']
    if kind == 'finding':
        names = ', '.join(sorted(_entity_keys(event.get('entities'))))[:160]
        return (f"{event['severity']:<8} {event.get('source') or '?'}: {event.get('rule_id')} - "
                f"{event.get('summary', '')}{_happened(event)}" + (f"  [{names}]" if names else ''))
    if kind == 'decision':
        parts = [f"{a['action']} {a.get('target') or ''}".strip() + f" ({a['status']}"
                 + (f": {a['guard']}" if a.get('guard') else '') + ')' for a in event.get('actions', [])]
        return f"decided by playbook {event.get('playbook')}: " + ('; '.join(parts) or 'no actions')
    if kind == 'action':
        text = f"{event.get('status')}: {event.get('action')} {event.get('target') or ''}".rstrip()
        if event.get('reason'):
            text += f" ({event['reason']})"
        if event.get('evidence'):
            text += ' -> ' + ', '.join(event['evidence'])
        return text + (f"  [id {event['id']}]" if event.get('id') else '')
    # Processing may be late, or another hold may still stop the process. This records a lease event,
    # not proof of an on-time physical resume. Keep event identity and exported history unchanged.
    what = 'expiry recorded' if event.get('expired') else 'undone'
    return f"{what}: {event.get('action')} {event.get('target') or ''}".rstrip() + f"  [undo of {event.get('undo_of')}]"


def _printable(render):
    """`render`, with each lone surrogate in what it returns shown as an escape. A file or program name that is not
    UTF-8 holds its odd bytes as surrogates (\\xNN), and an event received as JSON can hold any (\\uNNNN): UTF-8
    cannot encode them, so the page or text could not be written to a file, a strict terminal or the fleet view."""
    @functools.wraps(render)
    def shown(result):
        return _SURROGATE.sub(_escaped, render(result))
    return shown


_SURROGATE = re.compile('[\ud800-\udfff]')


def _escaped(match):
    code = ord(match.group())
    return f'\\x{code - 0xdc00:02x}' if 0xdc80 <= code <= 0xdcff else f'\\u{code:04x}'


@_printable
def text(result):
    lines = []
    if result['action'] == 'list':
        if not result['incidents'] and not result.get('recording', True):
            return ('No incidents are recorded: the response engine has not run on this machine, and only it '
                    'gathers findings into incidents. Set it up with `megalodon respond init`.\n')
        if not result['incidents']:
            return '\n'.join([f"No incidents in the last {_count(result['hours'], 'hour')}.",
                              *result.get('passes_note', ()),
                              *(f'Could not tell: {gap}.' for gap in result.get('gaps', ()))]) + '\n'
        for row in result['incidents']:
            where = f" on {', '.join(row['machines'])}" if row.get('machines') else ''
            lines.append(f"{row['incident']}  {row['severity']:<8} {row['first']} .. {row['last']}  "
                         f"{_count(row['findings'], 'finding')} from {', '.join(row['sources']) or '-'}{where}; "
                         f"{_count(row['actions_applied'], 'action')} carried out"
                         + (f"; joined by {', '.join(row['linked_by'][:4])}" if row.get('linked_by') else ''))
            for said in filter(None, (*_returned(row), *_staged(row), _weak(row))):
                lines.append(f'              {said}')
        lines += result.get('passes_note', ())
        return '\n'.join(lines) + '\n'
    for row in result['incidents']:
        lines.append(f"Incident {row['incident']} ({row['severity']}), {row['first']} .. {row['last']}")
        lines.append(f"  seen by: {', '.join(row['sources']) or '-'}")
        if row.get('machines'):
            lines.append(f"  machines: {', '.join(row['machines'])}"
                         + (f" (joined by {', '.join(row['linked_by'])})" if row.get('linked_by') else ''))
        for kind, values in row['entities'].items():
            lines.append(f"  {kind}: {', '.join(values)}")
        for said in _returned(row):
            lines.append(f'  linked: {said}')
        for said in _staged(row):
            lines.append(f'  stage: {said}')
        if _weak(row):
            lines.append(f'  weakness: {_weak(row)}')
        for said in _paced(row):
            lines.append(f'  commands: {said}')
    lines.append('')
    for event in result['events']:
        machine = f"{event['machine']:<14} " if event.get('machine') else ''
        tag = machine + ('' if result.get('incident') else f"{(event.get('incident') or '-')[:12]:<12} ")
        lines.append(f"{event.get('at') or '?':<20} {tag}{event['kind']:<8} {_line(event)}{_clock(event)}")
    return '\n'.join([*lines, *break_in_steps.lines(result)]) + '\n'


def _weak(row):
    """What is known of the attacked service's waiting fixes, or None when no finding names such a service (or the
    incident is a fleet's, joined from machines whose results are not here)."""
    return (row.get('weakness') or {}).get('text')


def _staged(row):
    """How far the attack has got, in sentences; nothing for a fleet's incident, whose sensors are elsewhere."""
    stage = row.get('stage') or {}
    return [text for text in (stage.get('text'), *(n['text'] for n in stage.get('near', ()))) if text]


def _returned(row):
    """What links it to earlier incidents, in sentences; nothing for a fleet's incident."""
    from .incident_returns import said
    return said(row)


def _paced(row):
    """How fast service accounts started programs around it, where there is a command log on this machine."""
    from .command_pace import said
    return said(row)


def _clock(event):
    """A note on an event whose recorded time is uncertain: the clock was not synchronized, stepped, or was not
    checked then."""
    quality = event.get('clock_quality')
    return f'  [clock {quality}]' if quality and quality != 'synchronized' else ''


@_printable
def page(result):
    """A static HTML page: no scripts, nothing loaded from elsewhere."""
    e = html.escape
    title = f"Incident {result.get('incident')}" if result.get('incident') else f"Timeline of {result.get('entity')}"
    rows = ''.join(f"<tr class=\"{e(ev['kind'])}\"><td>{e(str(ev.get('at') or ''))}</td>"
                   f"<td>{e((ev['machine'] + '/') if ev.get('machine') else '')}{e(str(ev.get('incident') or ''))}</td>"
                   f"<td>{e(ev['kind'])}</td>"
                   f"<td>{e(ev.get('severity', ''))}</td><td>{e(_line(ev) + _clock(ev))}</td></tr>" for ev in result['events'])
    heads = ''.join(f"<li><b>{e(r['incident'])}</b> {e(r['severity'])}, {e(str(r['first']))} to {e(str(r['last']))}: "
                    f"{_count(r['findings'], 'finding')} from {e(', '.join(r['sources']))}; {_count(r['actions_applied'], 'action')} "
                    f"carried out" + "".join(f"<br>{e(said)}" for said in (*_returned(r), *_staged(r), _weak(r), *_paced(r)) if said) + '</li>' for r in result['incidents'])
    told = break_in_steps.lines(result)
    steps = f"<pre>{e(chr(10).join(told[1:]))}</pre>" if told else ''
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{e(title)}</title>
<style>
body{{font:14px/1.4 system-ui,sans-serif;margin:16px;background:#fff;color:#111}}pre{{white-space:pre-wrap}}
table{{border-collapse:collapse;width:100%}}td{{border-bottom:1px solid #ddd;padding:4px 6px;vertical-align:top}}
tr.decision td{{color:#444}}tr.action td{{background:#fff6e0}}tr.undo td{{background:#e9f5ff}}
@media (prefers-color-scheme: dark){{body{{background:#111;color:#eee}}td{{border-color:#333}}
tr.action td{{background:#3a2e10}}tr.undo td{{background:#10283a}}tr.decision td{{color:#bbb}}}}
</style></head><body>
<h1>{e(title)}</h1><ul>{heads}</ul>{steps}
<table><tr><td><b>When</b></td><td><b>Incident</b></td><td><b>What</b></td><td><b>Severity</b></td><td><b>Detail</b></td></tr>
{rows}</table></body></html>
"""


@_printable
def list_page(result):
    """Incidents as a static HTML page, each linking to its own page on the fleet view."""
    e = html.escape
    rows = ''.join(f"<tr><td><a href=\"/timeline/{e(r['incident'])}\">{e(r['incident'])}</a></td>"
                   f"<td>{e(r['severity'])}</td><td>{e(str(r['first']))}</td><td>{e(str(r['last']))}</td>"
                   f"<td>{e(', '.join(r.get('machines', [])))}</td><td>{e(', '.join(r['sources']))}</td>"
                   f"<td>{r['findings']}</td><td>{r['actions_applied']}</td>"
                   f"<td>{e(', '.join(r.get('linked_by', [])))}</td></tr>" for r in result['incidents'])
    gaps = ''.join(f'<p>Could not tell: {e(gap)}.</p>' for gap in result.get('gaps', ()))
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>Fleet incidents</title>
<style>body{{font:14px/1.4 system-ui,sans-serif;margin:16px;background:#fff;color:#111}}
table{{border-collapse:collapse;width:100%}}td{{border-bottom:1px solid #ddd;padding:4px 6px}}
a{{color:#0645ad}}@media (prefers-color-scheme: dark){{body{{background:#111;color:#eee}}td{{border-color:#333}}
a{{color:#8ab4f8}}}}</style></head><body><h1>Fleet incidents, last {_count(result.get('hours'), 'hour')}</h1>{gaps}
<table><tr><td><b>Incident</b></td><td><b>Severity</b></td><td><b>First</b></td><td><b>Last</b></td>
<td><b>Machines</b></td><td><b>Seen by</b></td><td><b>Findings</b></td><td><b>Actions</b></td>
<td><b>Joined by</b></td></tr>{rows}</table></body></html>
"""


def write_private(path, content):
    """Write an export mode 600: it names addresses, programs, files and accounts."""
    path = Path(path).expanduser()
    if path.exists() and (path.is_symlink() or not stat.S_ISREG(path.lstat().st_mode)):
        raise TimelineError(f'{path} exists and is not a regular file')
    path.parent.mkdir(parents=True, exist_ok=True)
    handle, temporary = tempfile.mkstemp(prefix='.timeline-', dir=path.parent)
    try:
        os.fchmod(handle, 0o600)
        with os.fdopen(handle, 'w', encoding='utf-8') as stream:
            stream.write(content)
        os.replace(temporary, path)
    except BaseException:
        if os.path.exists(temporary):
            os.unlink(temporary)
        raise
    return str(path)


# ------------------------------------------------------------------ sending the timeline to the fleet collector

BATCH_SCHEMA = 'megalodon-timeline-batch-v1'
DEFAULT_CURSOR = '~/.local/state/megalodon/timeline-push.json'
MAX_BATCH_BYTES = 56 * 1024          # under the collector's 64 KiB limit, with room for the envelope
MAX_BATCHES = 50


def event_id(event):
    """A stable identity for an event: its content, without the incident it is filed under (that can merge)."""
    canonical = json.dumps({k: v for k, v in event.items() if k != 'incident'}, sort_keys=True,
                           separators=(',', ':'), default=str)
    return hashlib.sha256(canonical.encode()).hexdigest()[:24]


def _cursor(path):
    path = Path(path).expanduser()
    if not path.exists():
        return dict(last_at='', ids=[])
    try:
        value = json.loads(b''.join(_lines(path)))
    except (ValueError, RecursionError):
        raise TimelineError(f'{path} is not valid JSON') from None
    # Where the last push stopped: a record changed by hand or by someone else stops the push with this message,
    # not a traceback.
    if type(value) is not dict or type(value.get('last_at', '')) is not str or \
            type(value.get('ids', [])) is not list or not all(type(i) is str for i in value.get('ids', [])):
        raise TimelineError(f'{path} has an unsupported format')
    return value


def _events_url(settings, url=None):
    if url:
        return url
    base = settings['url']
    return base[:-len('/heartbeat')] + '/events' if base.endswith('/heartbeat') else base.rstrip('/') + '/events'


def _merges(ledger):
    """The engine's merge records as events: the collector applies them to events it already holds."""
    return [dict(at=r.get('at'), kind='merge', incident=r['incident'], merged=r['merged'])
            for r in _records(engine.observations_path(ledger))
            if r.get('kind') == 'merge' and isinstance(r.get('incident'), str) and isinstance(r.get('merged'), str)]


def _late_floor(at):
    """How far back from `at` a record can still be written: LATE before it, in UTC as records give times. In the
    first hour of year 1 that is the start of year 1; a time UTC cannot tell is its own floor."""
    moment = _parse(at)
    moment = moment and _utc(moment)
    if not moment:
        return at
    try:
        return _stamp(moment - LATE)
    except OverflowError:
        return _stamp(datetime.min.replace(tzinfo=timezone.utc))


def _every(ledger, journal):
    # The attacked service is for this machine's own view: what is sent stays as it was.
    every = [{k: v for k, v in event.items() if k not in ('service', 'category')}
             for event in events(ledger=ledger, journal=journal)]
    every += _merges(ledger)
    every.sort(key=lambda e: str(e.get('at') or ''))
    return [dict(event, event_id=event_id(event)) for event in every]


def pending(cursor, *, ledger=engine.DEFAULT_LEDGER, journal=None, every=None):
    """Events not yet sent, oldest first: those after the last one sent, by time and identity, and those up to
    LATE before it that were not sent (written after a later one was).

    Merges are sent too. An event already sent keeps the incident it was sent under, so the collector
    needs to hear when two incidents became one."""
    sent_at, sent = cursor.get('last_at', ''), set(cursor.get('ids', []))
    floor = _late_floor(sent_at)
    every = _every(ledger, journal) if every is None else every
    return [event for event in every if (at := str(event.get('at') or '')) > sent_at
            or (at >= floor and event['event_id'] not in sent)]


def push(*, config=None, cursor_path=DEFAULT_CURSOR, ledger=engine.DEFAULT_LEDGER, journal=None, url=None,
         send=None, now=None, dry_run=False):
    """Send events not yet sent to the fleet collector, signed with this machine's heartbeat key.

    With more than one heartbeat destination, each collector is sent what it has not had yet, from its own push
    record, and a collector that is down catches up later without holding the others back."""
    from . import tamper
    settings = tamper.heartbeat_settings(config or tamper.DEFAULT_HEARTBEAT, '')
    urls = tamper.destinations(settings)
    options = dict(ledger=ledger, journal=journal, send=send, now=now, dry_run=dry_run)
    if url is not None or len(urls) == 1:
        return _push_one(dict(settings, url=_events_url(settings, url)), cursor_path, **options)
    results = tamper.each_destination(
        urls, lambda each, cursor: _push_one(dict(settings, url=_events_url(dict(url=each))), cursor, **options),
        cursor_path)
    return dict(schema=SCHEMA, action='dry_run' if dry_run else 'push', sent=sum(r.get('sent', 0) for r in results),
                collectors=results)


def _push_one(settings, cursor_path, *, ledger, journal, send, now, dry_run):
    from . import tamper
    cursor = _cursor(cursor_path)
    every = _every(ledger, journal)
    when = {event['event_id']: str(event.get('at') or '') for event in every}
    queue = pending(cursor, every=every)
    sent, batches, skipped = 0, 0, 0
    send = send or tamper.send
    while queue and batches < MAX_BATCHES:
        batch, size = [], 0
        while queue:
            line = len(json.dumps(queue[0], sort_keys=True, default=str))
            if line > MAX_BATCH_BYTES:
                skipped += 1           # one event too large to send alone: counted, never blocks the rest
                queue.pop(0)
                continue
            if batch and size + line > MAX_BATCH_BYTES:
                break
            batch.append(queue.pop(0))
            size += line
        if not batch:
            break
        moment = now or _now()
        # The sequence is the time in milliseconds: it only grows, even if this machine's cursor is deleted.
        body = dict(schema=BATCH_SCHEMA, sensor=settings.get('sensor', ''), sequence=int(moment.timestamp() * 1000)
                    + batches, sent_at=moment.strftime('%Y-%m-%dT%H:%M:%SZ'), events=batch)
        body['mac'] = tamper._sign(settings['key'], body)
        if dry_run:
            sent, batches = sent + len(batch), batches + 1
            continue
        send(settings, body)
        sent, batches = sent + len(batch), batches + 1
        # What was sent as far back as a record can still be written, so a late one is told from a sent one.
        last = max([cursor.get('last_at', '')] + [str(e.get('at') or '') for e in batch])
        floor = _late_floor(last)
        ids = sorted(i for i in set(cursor.get('ids', [])) | {e['event_id'] for e in batch} if when.get(i, '') >= floor)
        cursor = dict(last_at=last, ids=ids)
        write_private(cursor_path, json.dumps(cursor, sort_keys=True))
    return dict(schema=SCHEMA, action='dry_run' if dry_run else 'push', url=settings['url'], sent=sent,
                batches=batches, remaining=len(queue), too_large=skipped)
