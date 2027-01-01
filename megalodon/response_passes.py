"""When the response engine ran, and what its last pass could not read.

Only a pass gathers findings into incidents, so "No incidents" says something about the times it ran and nothing
about the rest. Each full pass adds itself here, in the engine's own state file: passes close together become one
span, so a week of five-minute passes is one entry. A finding handed over by a live watch is not a pass: it says
nothing about the other sources.

Descriptive only. Nothing here decides, blocks or repairs anything.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

EVERY = 300                  # seconds between passes, as scheduled and as `respond watch` runs them by default
MISSED = 3                   # passes missed in a row before the time between two counts as one nothing looked at
MAX_SPANS = 400
MAX_GAPS, MAX_GAP_TEXT, MAX_SOURCES = 5, 300, 64
MAX_READ_SPANS = 20          # times one source was read without a break; the oldest go first
SHOWN = 3


def _stamp(moment):
    return moment.astimezone(timezone.utc).isoformat(timespec='seconds').replace('+00:00', 'Z')


def _moment(text):
    """A recorded time in UTC, or None."""
    try:
        moment = datetime.fromisoformat(text.replace('Z', '+00:00'))
        return moment.astimezone(timezone.utc) if moment.tzinfo else None
    except (AttributeError, TypeError, ValueError, OverflowError):
        return None


def kept(state):
    """Whether what the state holds of earlier passes can be read back."""
    spans, unread, read = state.get('passes', []), state.get('unread', {}), state.get('read', {})
    return (type(spans) is list
            and all(type(s) is dict and type(s.get('every')) is int and s['every'] > 0
                    and _moment(s.get('from')) and _moment(s.get('to')) for s in spans)
            and type(read) is dict
            and all(type(times) is list and all(type(t) is dict and _moment(t.get('from')) and _moment(t.get('to'))
                                                for t in times) for times in read.values())
            and type(unread) is dict
            and all(type(u) is dict and _moment(u.get('since')) and type(u.get('gaps')) is list
                    and all(type(g) is str for g in u['gaps']) for u in unread.values()))


def _allowed(every):
    return timedelta(seconds=MISSED * every)


def _note_read(state, at, before, read, resting):
    """Since when each source has been read without a break: today's policy and last gaps say nothing of last week."""
    known = state.setdefault('read', {})
    for name in sorted({*read, *resting}):
        times = known.get(name, [])
        if times and before is not None and times[-1]['to'] == before:
            times[-1]['to'] = at
        elif name in read and (times or len(known) < MAX_SOURCES):      # one at rest that was not read stays unknown
            known[name] = [*times, {'from': at, 'to': at}][-MAX_READ_SPANS:]


def note(state, now, gaps, *, deferred=(), every=EVERY, read=(), resting=()):
    """Add the pass that ran at `now` to the state. A source it left out on purpose keeps what was last said of it.
    `read` names the sources it read in full, and `resting` those that are on and were not due yet."""
    at, spans = _stamp(now), state.setdefault('passes', [])
    last = spans[-1] if spans else None
    # A clock set back starts a new span: the time it repeats is not time added to the last one.
    if last and _moment(last['from']) <= now <= _moment(last['to']) + _allowed(max(every, last['every'])):
        before_this = last['to']
        last.update(to=max(last['to'], at, key=_moment), every=every)
    else:
        before_this = None
        spans.append({'from': at, 'to': at, 'every': every})
        del spans[:-MAX_SPANS]
    _note_read(state, spans[-1]['to'], before_this, read, resting)
    before, unread = state.get('unread', {}), {}
    left_out = {setting.removesuffix('_manifest') for setting in deferred}
    state['last_deferred_count'] = len(left_out)  # Older states have no count, even after a successful pass.
    for gap in gaps:
        source = gap.partition(':')[0][:80]
        if source not in unread and len(unread) >= MAX_SOURCES:
            continue
        entry = unread.setdefault(source, dict(since=before.get(source, {}).get('since', at), gaps=[]))
        if len(entry['gaps']) < MAX_GAPS:
            entry['gaps'].append(gap[:MAX_GAP_TEXT])
    for source in left_out & before.keys() - unread.keys():
        unread[source] = before[source]
    # A file or program name that is not UTF-8 is escaped by JSON, as in the rest of the state.
    state['unread'] = unread


def view(state, now, hours):
    """What the passes cover of the last `hours`: when recording began, the last pass, and each time without one."""
    start = now - timedelta(hours=hours)
    spans = sorted((_moment(s['from']), _moment(s['to']), s['every']) for s in state.get('passes', []))
    spans = [s for s in spans if s[0] <= now]       # one dated later than now was written by a clock that was wrong
    result = dict(recorded_since=None, last_pass=None, running=None, missing=[], missing_seconds=0,
                  unread=[gap for entry in state.get('unread', {}).values() for gap in entry['gaps']])
    if not spans:
        return result
    reached, every, missing = spans[0][1], spans[0][2], []
    for begin, end, step in spans[1:]:
        if begin - reached > _allowed(max(step, every)):
            missing.append((reached, begin))
        if end >= reached:
            reached, every = end, step
    reached = min(reached, now)
    running = now - reached <= _allowed(every)
    if not running:
        missing.append((reached, now))
    missing = [(max(a, start), b) for a, b in missing if b > start]
    result.update(recorded_since=_stamp(spans[0][0]), last_pass=_stamp(reached), running=running,
                  missing=[{'from': _stamp(a), 'to': _stamp(b)} for a, b in missing],
                  missing_seconds=int(sum((b - a).total_seconds() for a, b in missing)))
    return result


def _long(seconds):
    for size, unit in ((86400, 'day'), (3600, 'hour'), (60, 'minute')):
        if seconds >= 2 * size or unit == 'minute':
            number = max(1, int(seconds // size))
            return f'{number} {unit}' + ('' if number == 1 else 's')


def sentences(seen, now, hours):
    """What a reader of "No incidents" needs to know, or nothing when the passes cover all of it."""
    if seen['last_pass'] is None:
        return ['Whether the response engine looked during that time is not recorded: no full pass of '
                '`megalodon respond run` is on record.']
    said = []
    if seen['running'] is False:
        said.append(f"The response engine last ran {_long((now - _moment(seen['last_pass'])).total_seconds())} ago, "
                    f"at {seen['last_pass']}: nothing found since then is gathered here. Run `megalodon respond run`, "
                    'and see `megalodon report` for why it stopped.')
    past = [m for m in seen['missing'] if seen['running'] or m['to'] != _stamp(now)]
    if past:
        total = sum((_moment(m['to']) - _moment(m['from'])).total_seconds() for m in past)
        longest = sorted(past, key=lambda m: _moment(m['from']) - _moment(m['to']))[:SHOWN]
        listed = ', '.join(f"{m['from']} to {m['to']}" for m in sorted(longest, key=lambda m: m['from']))
        said.append(f"The response engine did not run for {_long(total)} of that time (or this machine was off or "
                    f"asleep): {listed}"
                    + (f' and {len(past) - SHOWN} shorter' if len(past) > SHOWN else '')
                    + '. Logs and stored network findings from then may have been read later; what was running then '
                      'was not looked at.')
    if _moment(seen['recorded_since']) > now - timedelta(hours=hours):
        said.append(f"Its passes are on record only since {seen['recorded_since']}.")
    if seen['unread']:
        said.append(f"Its last pass could not read everything: {'; '.join(seen['unread'][:SHOWN])}"
                    + (f"; and {len(seen['unread']) - SHOWN} more" if len(seen['unread']) > SHOWN else '') + '.')
    return said
