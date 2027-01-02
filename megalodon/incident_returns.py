"""Did the attacker come back? Links between incidents the response engine keeps apart.

The engine joins findings into one incident only when they share something within `correlation_minutes`. Somebody who is
thrown out and returns two hours later starts a new incident, and a new address starts one at once. This reads the
recorded events and says, for an incident: what it shares with an earlier one, that something taken away is reported
again, that it began soon after an address was blocked, and that several startup entries were found in one check.

Like `attack_stage`, it is worked out when an incident is shown. It is written nowhere, joins no incidents, and changes
no severity, target, approval or action. Each sentence says what is shared, and no more: a shared file is a better sign
than a shared address, and nothing here proves that two incidents had one attacker.
"""
from __future__ import annotations

from bisect import bisect_right
from datetime import timedelta

from .attack_stage import index, moment, stage_of

WITHIN = timedelta(days=30)         # how long after an incident something it named can link a later one to it
AFTER_BLOCK = timedelta(hours=1)    # a choice, not a measurement: attackers have come back from new addresses within minutes
TOGETHER = 3                        # this many new entries in one check are told as a group
MAX_LINKS = 3                       # earlier incidents named for one incident
MAX_NAMED = 4                       # entries named of a group

WORDS = {'file': 'file', 'persistence': 'startup entry, account or key', 'process': 'program', 'account': 'account',
         'address': 'address', 'name': 'domain name'}
# A program the system came with, an account, an address and a name are shared by much that has nothing to do with each
# other. So are the files these checks name: what was read or wiped, not what somebody left.
SYSTEM = ('/usr/', '/bin/', '/sbin/', '/lib/', '/lib64/', '/opt/', '/snap/')
READ_NOT_LEFT = frozenset({'credentials', 'secrets', 'canary', 'logwatch', 'logs', 'hardening'})
REMOVES = {'quarantine_file': 'file', 'disable_persistence': 'persistence'}


def _named(value, limit=120):
    text = ''.join(c if c.isprintable() or '\ud800' <= c <= '\udfff' else '?' for c in str(value))
    return text if len(text) <= limit else text[:limit - 1] + '…'


def _when(at):
    return f'{at:%Y-%m-%d %H:%M} UTC'


def _keys(event, exclude):
    """(kind, value, strong) for what a finding names that can link incidents: never a port or a process ID, which are
    used again by something else."""
    for named, values in (event.get('entities') or {}).items():
        kind = 'address' if named == 'peer' else named
        if kind not in WORDS:
            continue
        for value in values:
            if kind == 'address' and value in exclude:
                continue
            own = kind == 'process' and str(value).startswith('/') and not str(value).startswith(SYSTEM)
            strong = kind == 'persistence' or ((kind == 'file' or own) and event.get('source') not in READ_NOT_LEFT)
            yield kind, value, strong


def _serious(event):
    return event.get('severity') in ('HIGH', 'CRITICAL')


def links(events, exclude=frozenset()):
    """{incident: {'links': [...], 'together': {...} or None}} for incidents with something to say.

    `events` are the timeline's. `exclude` holds addresses that say nothing when shared: this machine's own, its
    gateways and its DNS servers.
    """
    findings, blocks, removed = [], [], {}
    # When each action was undone. A block that ran out was in force until then, and links as one that was not undone.
    undone = {}
    for event in events:
        if event['kind'] == 'undo' and not event.get('expired') and moment(event) is not None:
            undone.setdefault(event.get('undo_of'), moment(event))
    for event in events:
        at = moment(event)
        if at is None:
            continue
        if event['kind'] == 'finding' and event.get('incident'):
            findings.append((at, event))
        elif event['kind'] == 'action' and event.get('status') == 'applied':
            if event.get('action') == 'block_address' and event.get('incident'):
                blocks.append((at, undone.get(event.get('id')), event))
            elif event.get('action') in REMOVES and event.get('target'):
                removed.setdefault((REMOVES[event['action']], event['target']), []).append(
                    (at, undone.get(event.get('id')), event.get('incident')))
    findings.sort(key=lambda pair: pair[0])
    first, rules, inside = {}, {}, {}
    for at, event in findings:
        first.setdefault(event['incident'], at)
        rules.setdefault(event['incident'], set()).add(event.get('rule_id'))
        if _serious(event) and index(stage_of(event)) >= index('got in'):
            inside.setdefault(event['incident'], {})[event.get('rule_id')] = None

    last, found = {}, {}
    for at, event in findings:
        here, severe = event['incident'], event.get('severity')
        if severe in ('INFO', 'LOW'):
            continue
        for kind, value, strong in _keys(event, exclude):
            before = last.get((kind, value), {})
            for other, (then, old) in before.items():
                # One that was still going on, or began later, is not an earlier incident.
                if other == here or not timedelta(0) < at - then <= WITHIN or first[other] >= first[here]:
                    continue
                if not strong and not (_serious(event) and _serious(old)):
                    continue
                gone = [(t, by) for t, back, by in removed.get((kind, value), ())
                        if then <= t <= at and (back is None or back > at)]
                same = bool(event.get('key')) and event.get('key') == old.get('key')
                unseen = moment(dict(at=event['gone'])) if same and event.get('gone') else None
                how = ('removed_and_back' if gone or unseen else 'reported_again' if same else
                       'shared' if strong else 'weak')
                link = dict(incident=other, how=how, kind=kind, value=value, at=at, before=then,
                            removed=max(t for t, _ in gone) if gone else None,
                            removed_in=max(gone, key=lambda g: g[0])[1] if gone else None, unseen=unseen)
                current = found.setdefault(here, {}).get(other)
                if current is None or _rank(link) < _rank(current):
                    found[here][other] = link
            before[here] = (at, event)
            last[kind, value] = before if len(before) <= 64 else dict(list(before.items())[-64:])

    began_at = sorted((began, here) for here, began in first.items() if here in inside)
    times = [began for began, _ in began_at]
    for at, lifted, block in blocks:
        for began, here in began_at[bisect_right(times, at):bisect_right(times, at + AFTER_BLOCK)]:
            other = block['incident']
            if here == other or other in found.get(here, {}) or (lifted is not None and lifted <= began):
                continue
            alike = [rule for rule in inside[here] if rule in rules.get(other, ())]
            if alike:
                found.setdefault(here, {})[other] = dict(
                    incident=other, how='after_block', kind='address', value=block.get('target'), at=began, before=at,
                    removed=None, rule_id=alike[0])

    groups = {}
    for _, event in findings:
        if event.get('source') == 'persistence' and event.get('rule_id') == 'PERSISTENCE_ADDED':
            group = groups.setdefault(event.get('observed_at') or event.get('at'), {})
            for value in (event.get('entities') or {}).get('persistence', ()):
                group.setdefault(value, event['incident'])
    together = {}
    for seen, group in groups.items():
        if len(group) >= TOGETHER:
            for incident in group.values():
                together.setdefault(incident, dict(seen_at=seen, entries=sorted(group)))

    out = {}
    for incident in {*found, *together}:
        chosen = sorted(found.get(incident, {}).values(), key=lambda k: (_rank(k), -k['before'].timestamp()))[:MAX_LINKS]
        out[incident] = dict(
            links=[dict(incident=k['incident'], how=k['how'], kind=k['kind'], value=k['value'], text=_text(k))
                   for k in chosen],
            together=dict(together[incident], text=_together(together[incident])) if incident in together else None)
    return out


def _rank(link):
    return ('removed_and_back', 'shared', 'reported_again', 'weak', 'after_block').index(link['how'])


def _text(link):
    what, other = f"{WORDS[link['kind']]} {_named(link['value'])}", link['incident']
    if link['how'] == 'removed_and_back' and not link['removed']:
        return (f"Back after it was gone: the {what} was in incident {other}, a check {_when(link['unseen'])} no longer "
                f"found it, and it was reported again {_when(link['at'])}. Something may be putting it back, or the "
                f"attacker may have returned.")
    if link['how'] == 'removed_and_back':
        return (f"Back after it was taken away: the {what} was removed {_when(link['removed'])} (incident {link['removed_in'] or other}) and "
                f"reported again {_when(link['at'])}. Something may be putting it back, or the attacker may have "
                f"returned.")
    if link['how'] == 'reported_again':
        return (f"Reported before: the {what} was in incident {other} ({_when(link['before'])}) and again "
                f"{_when(link['at'])}. No removal is recorded, so it may have been here all along.")
    if link['how'] == 'shared':
        return (f"This may be the same attacker coming back: the {what} is also in incident {other} "
                f"({_when(link['before'])}), and here {_when(link['at'])}. Your own work on it can look the same.")
    if link['how'] == 'weak':
        return (f"Same {what} as incident {other} ({_when(link['before'])}), and here {_when(link['at'])}. That is a "
                f"weak link: others can use it too.")
    minutes = max(1, round((link['at'] - link['before']).total_seconds() / 60))
    return (f"Began {minutes} minute{'' if minutes == 1 else 's'} after {_named(link['value'])} was blocked in incident "
            f"{other}, with the same kind of finding ({link['rule_id']}). No proven link: an attacker can change address, "
            f"and so can somebody else.")


def _together(group):
    names = [_named(v) for v in group['entries']]
    more = len(names) - MAX_NAMED
    return (f"{len(names)} new startup entries, accounts or keys were found together in one check: "
            f"{', '.join(names[:MAX_NAMED])}" + (f' and {more} more' if more > 0 else '')
            + '. Look at all of them before removing one. Installing software can do this too, and the check knows when '
              'it saw them, not when they were made.')


def said(row):
    """The sentences for one timeline row."""
    back = row.get('returns') or {}
    return [*(k['text'] for k in back.get('links', ())), *([back['together']['text']] if back.get('together') else [])]
