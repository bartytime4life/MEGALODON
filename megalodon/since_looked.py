"""What is new since the owner last looked at the report, for the first part of `megalodon report`.

"Looked" is a mark the owner sets with `megalodon report --looked`. Nothing else moves it: not a scheduled report, not a
report that was only printed. The mark (``results/looked.json``, mode 600) keeps what each check had open then, in a
few words. While there is a mark, `results.keep` also hands each run to `follow`, so that something that came and went
between two looks is still told.

Something that is no longer found is "not seen again", and only after a run that read everything. That is not proof that
it was fixed. A check with no run since the mark is "not checked", never "nothing new".
"""
from __future__ import annotations

from contextlib import contextmanager
import hashlib
import json
import os

from . import results

MARK_SCHEMA = 'megalodon-looked-v1'
SINCE_SCHEMA = 'megalodon-since-looked-v1'
MAX_ITEMS = 3000                # of one check; past this it says that not all was compared
MAX_NEW = 300                   # kept between two looks for one check; the rest are counted
SHOWN = 12                      # lines of each list in the report; `--all` and JSON have every one
# What these find happened at one moment. That it is not found again says nothing.
EVENTS = frozenset({'logins', 'logwatch', 'egress', 'credentials', 'ancestry', 'web-crashes'})
GROUPS = (('new', 'New findings'), ('sign_ins', 'Sign-ins that did not fit'),
          ('listening', 'Programs that started listening'), ('ways', 'New ways to become root'),
          ('keys', 'New keys that can sign in'), ('ports', 'The firewall answers differently'),
          ('changed', 'Seen before, but different now'), ('gone', 'Not seen again'))
_GROUP_OF = {'logins': 'sign_ins', 'listeners': 'listening'}
_KIND_GROUP = {'way': 'ways', 'key': 'keys', 'port': 'ports'}


class LookedError(OSError):
    pass


def _hash(*parts):
    return hashlib.sha256(json.dumps(parts, sort_keys=True, default=str).encode('utf-8', 'surrogatepass')).hexdigest()[:24]


def _finding_item(check, finding):
    from .security_report import _rule, _severity, _where, clean, readable
    rule, where = _rule(check, finding), _where(finding)
    detail = finding.get('detail') or finding.get('message') or finding.get('summary')
    return dict(kind='finding', rule=clean(rule, 80), where=clean(where, 200) if where else '',
                severity=_severity(finding.get('severity')), text=readable(detail, 240) if detail else '')


def _items(check, record):
    """{key: item} of everything a record has open, and whether all of it fits. An item's `mark` changes when what is
    said about it does."""
    record = record if isinstance(record, dict) else {}
    result = record.get('result') if isinstance(record.get('result'), dict) else {}
    found, told, marks = {}, set(), {}

    def add(key, item, mark):
        key = _hash(key)
        if key not in found and len(found) >= MAX_ITEMS:
            return False
        found.setdefault(key, item)
        marks.setdefault(key, set()).add(mark)      # two in one place are told as one, and the same one twice is one
        return True

    whole = True
    opened, unlisted = results._open(record)
    seen = record.get('seen') or {}
    watched = [f for f in seen.get('findings') or () if isinstance(f, dict)]
    if seen.get('error') or seen.get('at_least') or (seen.get('total') or 0) > len(watched):
        whole = False                   # what a live watch saw is not all known here
    for finding, _ in [*opened, *((f, None) for f in watched)]:
        item, mark = _finding_item(check, finding), _hash(results.identity(finding))
        told.add(finding.get('subject'))
        # A sign-in or a connection is one event: another for the same account is a new one, not a changed one.
        key = ('event', mark) if check in EVENTS or not item['where'] else ('finding', item['rule'], item['where'])
        whole &= add(key, item, mark)
    from .security_report import clean
    for way in result.get('ways') or () if check == 'access' else ():
        if isinstance(way, dict) and isinstance(way.get('id'), str) and way['id'] not in told:
            from .root_access import JUDGEMENTS
            asks = {'none': ', no password asked', 'root': ", asks for root's password"}.get(way.get('password'), '')
            whole &= add(('way', way['id']), dict(kind='way', rule='way', where=clean(way['id'], 200), severity=None, text=clean(
                f'{JUDGEMENTS.get(way.get("judgement"), "not judged")}{asks} ({way.get("place")})', 240)),
                _hash([way.get(k) for k in ('judgement', 'password', 'why', 'except')]))
    for key in result.get('keys') or () if check == 'keys' else ():
        if isinstance(key, dict) and isinstance(key.get('fingerprint'), str):
            limits = key.get('limits') if isinstance(key.get('limits'), dict) else {}
            named = f' ({key["name"]})' if key.get('name') else ''
            whole &= add(('key', key.get('account'), key['fingerprint'], key.get('file')), dict(
                kind='key', rule='key', where=clean(f'{key.get("account")} {key["fingerprint"]}', 200), severity=None,
                text=clean(f'in {key.get("file")}{named}' + ('' if key.get('opens') else ', does not open it now'), 240)),
                _hash(limits, key.get('opens')))
    firewall = result.get('firewall') if isinstance(result.get('firewall'), dict) else {}
    ports = firewall.get('ports') if isinstance(firewall.get('ports'), dict) else {}
    for port, answer in ports.items() if check == 'listeners' else ():
        if isinstance(answer, dict):
            whole &= add(('port', port), dict(kind='port', rule='firewall', where=clean(port, 60), severity=None,
                                              text=clean(answer.get('text') or answer.get('answer'), 240)),
                         _hash(answer.get('answer'), answer.get('text')))
    for key, item in found.items():
        item['mark'] = next(iter(marks[key])) if len(marks[key]) == 1 else _hash(*sorted(marks[key]))
    return found, whole and not unlisted and not record.get('truncated')


# ------------------------------------------------------------------ the mark, and what was followed since

@contextmanager
def _locked(folder):
    if results.fcntl is None:
        raise LookedError('this needs file locking (fcntl), which this system lacks')
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(folder / '.looked.lock', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        results.fcntl.flock(fd, results.fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def _load(path, schema):
    """A file this module wrote, None where there is none; LookedError where it cannot be trusted."""
    log = results._read_seen(path)          # a mode-600 file of our own, never a link or a pipe, and not without end
    if log is None:
        return None
    try:
        value = json.loads(log[0])
        if value['schema'] != schema or type(value['at']) is not str or type(value['checks' if schema == MARK_SCHEMA
                                                                                else 'items']) is not dict:
            raise ValueError
    except (ValueError, KeyError, TypeError, RecursionError):
        raise LookedError(f'{path} is not a file this command wrote') from None
    return value


def _save(name, value, folder):
    data = json.dumps(value, sort_keys=True)
    if len(data) > results.MAX_SEEN_BYTES:
        raise LookedError(f'{name}.json would be larger than 8 MiB')
    results._write(name, data, folder)


def _run(record):
    """What tells one kept run from another, or None where there is none: a live watch's own log is not a run."""
    if not record or ('seen' in record and record.get('ran') is None and not record.get('error')):
        return None
    return _hash({k: v for k, v in record.items() if k != 'seen'})


def snapshot(now, *, folder=None):
    """What each check has open now: taken before a report is built, and saved by `mark` once it was shown."""
    checks = {}
    for name, record in results.latest(folder=folder).items():
        items, whole = _items(name, record)
        checks[name] = dict(run=record.get('at'), is_run=_run(record), items=items, whole=whole, **({'error': True} if record.get('error') else {}))
    return dict(schema=MARK_SCHEMA, at=now.strftime('%Y-%m-%dT%H:%M:%S.%fZ'), checks=checks)


def mark(taken, *, folder=None):
    """Move "looked" to this snapshot. Only `megalodon report --looked` calls this.

    A check may have run since the snapshot, and no report has shown what it found: that is kept as new since the mark.
    More than one run may have ended in between, so the report also says that not every run of it was followed."""
    folder = results._folder(folder)
    with _locked(folder):
        try:
            last = _load(folder / 'looked.json', MARK_SCHEMA)
        except OSError:
            last = None
        _save('looked', taken, folder)
        for check, record in results.latest(folder=folder).items():
            if _run(record) is None or _run(record) == (taken['checks'].get(check) or {}).get('is_run'):
                continue
            earlier = _followed(check, folder) or {}
            since = dict(schema=SINCE_SCHEMA, at=taken['at'], runs=0, items={}, more=0, missed=True)
            if last and earlier.get('at') == last['at']:
                known = (taken['checks'].get(check) or {}).get('items') or {}
                since['items'] = {key: item for key, item in earlier['items'].items()
                                  if key not in known and str(item.get('first')) >= taken['at'][:19] + 'Z'}
            _journal(check, record, taken, since, folder)
    return taken['at']


def _followed(check, folder):
    try:
        return _load(folder / f'looked-since-{check}.json', SINCE_SCHEMA)
    except OSError:
        return None


def _journal(check, record, looked, since, folder):
    """Add what one run found that was not there at the mark to what was followed since, and keep it."""
    before = looked['checks'].get(check) or {}
    since.update(runs=since['runs'] + 1, last_run=record.get('at'))
    for key, item in _items(check, record)[0].items():
        if key in before.get('items', {}) or key in since['items'] or item['kind'] == 'port':
            continue
        if len(since['items']) >= MAX_NEW:
            since['more'] += 1
        else:
            since['items'][key] = dict(item, first=record.get('at'))
    _save(f'looked-since-{check}', since, folder)


def follow(check, record, *, folder=None):
    """Keep what one run found that was not there at the mark. Does nothing until there is a mark."""
    folder = results._folder(folder)
    if not (folder / 'looked.json').exists():
        return
    with _locked(folder):
        looked = _load(folder / 'looked.json', MARK_SCHEMA)
        if looked is None:
            return
        since = _followed(check, folder)
        if since is None or since['at'] != looked['at']:
            since = dict(schema=SINCE_SCHEMA, at=looked['at'], runs=0, items={}, more=0)
        _journal(check, record, looked, since, folder)


# ------------------------------------------------------------------ the comparison

def compare(latest, *, folder=None, watching=(), names=None):
    """What is different from the mark, for the report. `latest` is results.latest(); `watching` the checks a live
    watch runs all the time; `names` the checks the report covers."""
    folder = results._folder(folder)
    out = dict(at=None, problem=None, groups={name: [] for name, _ in GROUPS}, not_checked=[], never=[], partly=[],
               quiet=[], not_followed=[], more=0)
    try:
        looked = _load(folder / 'looked.json', MARK_SCHEMA)
    except OSError as exc:
        out['problem'] = f'When you last looked is not known: {exc}'
        return out
    if looked is None:
        return out
    out['at'] = looked['at']
    for check in names or results.NAMES:
        _compare(check, latest.get(check), looked['checks'].get(check) or {}, looked['at'], folder, out, check in watching)
    from .security_report import RANK
    for rows in out['groups'].values():
        rows.sort(key=lambda row: (RANK.index(row['severity']) if row['severity'] else len(RANK), row['check'], row['where']))
    return out


def _compare(check, record, before, at, folder, out, watched):
    if record is None:
        if before.get('run'):
            out['not_checked'].append(check)        # accepted or started over since, and not run again
        elif not watched:
            out['never'].append(check)
        return
    old = before.get('items') if isinstance(before.get('items'), dict) else {}
    now, whole = _items(check, record)
    ran = bool(record.get('at')) and record.get('at') != before.get('run')
    since = None
    if ran:
        since = _followed(check, folder)
        if since is None or since['at'] != at or since.get('last_run') != record.get('at') or since.get('missed'):
            out['not_followed'].append(check)
            since = since if since and since['at'] == at else None
    since = since or dict(items={}, more=0)
    out['more'] += since.get('more') or 0
    complete = ran and whole and results.complete(record.get('result'), record.get('exit_code'))
    if check in results.JUDGED_WHOLE and ran and whole and record.get('ran') and record.get('exit_code') in (0, 1):
        complete = True
    told = False

    def tell(group, item, **more):
        nonlocal told
        told = True
        out['groups'][group].append(dict({k: v for k, v in item.items() if k != 'mark'}, check=check, **more))

    for key, item in {**since['items'], **now}.items():
        first = since['items'].get(key, {}).get('first')
        if key not in old:
            # A port that opened is the listener's own finding: here only what the firewall says of one known before.
            if item['kind'] != 'port':
                tell(_KIND_GROUP.get(item['kind']) or _GROUP_OF.get(check, 'new'), item, **({'first': first} if first else {}),
                     **({'over': True} if key not in now and complete and check not in EVENTS else {}))
        elif key in now and now[key]['mark'] != old[key].get('mark'):
            tell('ports' if item['kind'] == 'port' else 'changed', item, before=old[key].get('text'))
    if complete and check not in EVENTS and before.get('whole', True):
        for key, item in old.items():
            if key not in now and item.get('kind') != 'port':
                tell('gone', item)
    if not ran:
        out['not_checked'].append(check)
    elif not complete:
        out['partly'].append(check)
    elif not told:
        out['quiet'].append(check)


# ------------------------------------------------------------------ in words

def lines(since, titles, *, shown=SHOWN):
    """[(heading or None, [lines])] for the report: the same words in the text and on the page."""
    from .security_report import clean, count
    if since.get('problem'):
        return [(None, [clean(since['problem'])])]
    if not since.get('at'):
        return [(None, ['You have not marked a report as looked at yet, so what is new cannot be told apart.'])]

    def named(checks):
        return ', '.join(titles[c][:1].lower() + titles[c][1:] if titles[c][1:2].islower() else titles[c] for c in checks)
    out, groups = [], since['groups']
    for name, heading in GROUPS:
        rows = groups[name]
        if not rows:
            continue
        said = []
        for row in rows[:shown] if shown else rows:
            level = f'{row["severity"]} ' if row.get('severity') else ''
            what = f'{row["rule"]}: ' if row['kind'] == 'finding' else ''
            line = f'{level}{what}{row["where"] or titles[row["check"]]}'
            if row.get('before') is not None and row['before'] != row['text']:
                line += f'. Was: {row["before"] or "nothing said"}. Now: {row["text"]}'
            elif row['text']:
                line += f'. {row["text"]}'
            line = clean(line, 600)
            line += f' (first seen {row["first"][:16].replace("T", " ")} UTC)' if row.get('first') else ''
            line += ' (not seen again at the last run)' if row.get('over') else ''
            said.append(line)
        if len(rows) > len(said):
            said.append(f'…and {len(rows) - len(said)} more: megalodon report --all')
        aside = ' (this does not say they were fixed)' if name == 'gone' else ''
        out.append((f'{heading}{aside}: {len(rows)}', said))
    notes = []
    if not any(groups.values()):
        quiet = len(since['quiet'])
        notes.append(f'Nothing new in the {count(quiet, "check")} that ran in full since.' if quiet else
                     'No check has run in full since, so there is nothing to say about what is new.')
    if since['more']:
        notes.append(f'{since["more"]} more new ones were counted but not kept.')
    for key, words in (('not_checked', 'Not checked since'), ('partly', 'Only partly checked'),
                       ('not_followed', 'Not every run was followed, so something that came '
                                                    'and went may be missing')):
        if since[key]:
            notes.append(f'{words}: {named(since[key])}.')
    if since['never']:
        notes.append(f'{count(len(since["never"]), "check")} never ran: marked "Has not run yet" below.')
    return [*out, (None, notes)]
