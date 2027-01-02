"""Names published from real break-ins, looked for on this computer. A clue for a reader, never proof.

Responders described files, accounts and keys named `zz` or `i` and a number that rises as the attack goes on, and web
clients that name themselves. `megalodon timeline names` looks for those in recent file names, accounts, startup
entries, SSH key comments, the command log, web logs and recorded incidents, and puts them in the order of the number.

Names are easy to change, real security tests use the same ones, and `i` and a number is also how ordinary parts of
Linux are named. So nothing here is a finding: no severity is given, the response engine does not read it, and it is
not handed to a model. An `i` name is listed only when a recorded incident says something else about the same thing.
Whoever made a name chose its text: only the part that matches is taken as a name, and the rest is cut and cleaned.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import itertools
import os
from pathlib import Path
import re
import time
from urllib.parse import unquote

from . import web_formats

SCHEMA = 'megalodon-leftover-names-v1'
SEARCH = ('/tmp', '/var/tmp', '/dev/shm', '/home', '/root', '/srv', '/opt', '/var/www', '/etc', '/usr/local', '/var/spool')
MAX_FILES = 400_000
MAX_SECONDS = 60.0
MAX_LISTED = 500
MAX_TARGET = 8 * 1024
NONE = 'none of these names were found'

# A name on its own: nothing that is a letter or a digit on either side, so `quartex` and `i60841f` are others.
NAME = re.compile(r'(?<![A-Za-z0-9])(?:(?P<zz>zz)(?P<zn>\d{3,6})|(?P<i>i)(?P<n>\d{3,5})|(?P<art>art(?:e)?x)(?P<an>\d{0,6}))'
                  r'(?![A-Za-z0-9])', re.I | re.ASCII)
QUOTED = re.compile(r'"((?:[^"\\]|\\.)*)"')
PATH = re.compile(r'''/[^\s=:,;|&<>()'"]*''')
CLIENT = re.compile(r'(?<![\w.-])(?:norma/0\.4|artex-enrich/1\.0)(?![\w.-])', re.I | re.ASCII)
# Processors, graphics and other parts that Linux itself names `i` and a number.
ORDINARY = frozenset('i' + n for n in (
    '186 286 386 486 586 686 786 860 960 740 752 810 815 820 830 840 845 850 852 854 855 865 875 910 915 925 945 946 965 '
    '975 801 802 2000 2400 3000 3200 5000 5100 5400 5500 6300 7300 7500 7525 8042 8237 8253 8254 8255 8259 82365 82092 '
    '82860 82875 82975 82443 1480 3100 5520 18000').split())
FAMILIES = (('zz', 'zz and a number'), ('artex', 'artx or artex'), ('i', 'i and a number'), ('client', 'web client'))


def _quiet(name):
    return name.lower() in ORDINARY


def names_in(text):
    """(family, name, number or None) for each published name in `text`, ordinary Linux names left out."""
    for match in NAME.finditer(text):
        if match['zz']:
            yield 'zz', match.group(), int(match['zn'])
        elif match['i']:
            if match['i'] == 'i' and not _quiet(match.group()):
                yield 'i', match.group(), int(match['n'])
        else:
            yield 'artex', match.group(), int(match['an']) if match['an'] else None


def _iso(seconds):
    try:
        return datetime.fromtimestamp(seconds, timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
    except (ValueError, OverflowError, OSError):
        return None


class _Hits:
    def __init__(self):
        self.rows = {}

    def add(self, family, name, number, place, where, at=None, about=()):
        """One line for a name in one place, with how often and since when. `about` is what an incident could name too."""
        from .security_report import clean
        key = (family, name, place, where)
        row = self.rows.get(key)
        if row is None:
            row = self.rows[key] = dict(family=family, name=name, number=number, place=place, where=clean(where, 200),
                                        at=at, count=0, incident=None, about=set())
        row['count'] += 1
        row['about'].update(about)
        if at and (row['at'] is None or at < row['at']):
            row['at'] = at


# ------------------------------------------------------------------ where the names are looked for

def _files(hits, real, search, since, gaps):
    started, seen, older, closed = time.monotonic(), 0, 0, []

    def unread(exc):
        if not isinstance(exc, FileNotFoundError):            # removed while it was being read
            closed.append(exc)

    def done():
        if closed:
            gaps.append(f'{len(closed)} folder{"" if len(closed) == 1 else "s"} could not be read')
        return older

    for start in search:
        top = os.path.join(real, start.lstrip('/'))
        if os.path.islink(top) or not os.path.isdir(top):
            if search is not SEARCH:
                gaps.append(f'{start} is not a folder here')
            continue
        for folder, dirs, files in os.walk(top, onerror=unread, followlinks=False):
            for name in sorted([*dirs, *files]):
                seen += 1
                found = list(names_in(name))
                if not found:
                    continue
                path = os.path.join(folder, name)
                shown = '/' + os.path.relpath(path, real)
                if 'megalodon' in shown.lower():        # its own guides carry the word in their names
                    found = [row for row in found if row[0] != 'artex']
                try:
                    changed = os.lstat(path).st_ctime
                except OSError:
                    continue
                if changed < since:
                    older += sum(family != 'i' for family, _, _ in found)
                    continue
                for family, label, number in found:
                    hits.add(family, label, number, 'file', shown, _iso(changed), {('file', shown), ('process', shown)})
            if seen > MAX_FILES or time.monotonic() - started > MAX_SECONDS:
                gaps.append(f'only part of the folders were searched ({seen} names)')
                return done()
    return done()


def _accounts_and_entries(hits, root, gaps):
    from . import persistence_watch as pw
    own = str(Path.home()) if root == '/' else os.path.join(root, 'root')
    state = pw.snapshot(root=root, home=own, setuid_dirs=())
    homes = {name: pw.home_folder(account['home'], root) for name, account in state['accounts'].items()}
    for account in state['accounts']:
        for family, label, number in names_in(account):
            hits.add(family, label, number, 'account', account, None, {('account', account)})
    for key, entry in state['entries'].items():
        location = key.partition(':')[2]
        # `~/x` is in this account's own home and `~bob/x` in bob's: tell it by its full path, as the file search does.
        head, _, rest = location.partition('/')
        folder = own if head == '~' else homes.get(head[1:]) if head.startswith('~') else root
        path = os.path.join(folder, rest) if folder and rest else None
        shown = '/' + os.path.relpath(path, root) if path else location
        try:
            at = _iso(os.lstat(path).st_ctime) if path else None
        except OSError:
            at = None
        about = {('persistence', key), ('file', location), ('file', shown)}
        for family, label, number in names_in(os.path.basename(location)):
            hits.add(family, label, number, 'startup entry', shown, at, about)
        for ssh in entry.get('keys') or ():
            for family, label, number in names_in(str(ssh.get('comment', ''))):
                hits.add(family, label, number, 'SSH key comment', shown, at, about)
    if state['gaps']:
        unread = len(state['gaps'])
        gaps.append(f'{unread} startup or key location{"" if unread == 1 else "s"} could not be read'
                    + ('' if os.geteuid() == 0 else ': run it with sudo'))


def _commands(hits, log, since, gaps):
    from . import command_log
    try:
        entries = command_log.entries(log)
    except (command_log.CommandLogError, OSError) as exc:
        gaps.append(f'the command log could not be read: {exc}')
        return
    if not entries:
        gaps.append('there is no command log here (`megalodon commands init`)')
    floor, first = _iso(since), {}
    for entry in entries:
        at = entry.get('at') if isinstance(entry.get('at'), str) else None
        if entry.get('kind') != 'exec' or (at or '') < floor:
            continue
        words = [str(w) for w in (entry.get('program') or '', *(entry.get('argv') or ()))]
        # The command itself is not shown: it can hold a secret. The line of the log says where to read it.
        place = f"line {entry.get('seq')}, {os.path.basename(words[0]) or 'a program'}"
        for family, label, number in {found for word in words for found in names_in(word)}:
            # Only the path the name is in: an incident about the program that was run says nothing about the name.
            about = {(kind, path) for word in words for path in PATH.findall(word) if label in path
                     for kind in ('file', 'process')}
            hits.add(family, label, number, 'command log', first.setdefault(label, place), at, about)


def _agent(text, rest, others):
    """What a log line gives as the web client's own name; a referrer or a page that holds such a name is not one."""
    if rest is not None:                              # "referrer" "client" after the status and size
        words = QUOTED.findall(rest)
        return words[1] if len(words) > 1 else ''
    if text.startswith('{'):
        value = web_formats._object(text) or {}
        request = value.get('request')
        headers = request.get('headers') if isinstance(request, dict) else None
        return ' '.join(str(said) for fields in (value, headers) if isinstance(fields, dict) for key, said in fields.items()
                        if key.lower().replace('-', '_').endswith('user_agent'))
    words = text.split(' ')
    if 'cs(User-Agent)' in others.columns and len(words) == len(others.columns):
        return words[others.columns.index('cs(User-Agent)')].replace('+', ' ')
    # HAProxy's captured headers have no names: {site|client}. A client's name starts its field; a referrer does not.
    fields = [f for part in re.findall(r'\{([^}]*)\}', text.partition('"')[0]) for f in part.split('|')]
    return next((f for f in fields if CLIENT.match(f)), '')


def _web(hits, logs, since, gaps, required):
    from . import web_review
    from .validation import ValidationError
    for path in logs:
        others = web_formats.FormatReader()
        try:
            for raw in web_review.read_lines(path):
                text = raw[:web_formats.MAX_JSON_LINE_BYTES if raw.startswith(b'{') else MAX_TARGET].decode('utf-8', 'replace').rstrip('\r\n')
                plain = unquote(text) if '%' in text else text
                if CLIENT.search(text) is None and NAME.search(plain) is None and not text.startswith('#'):
                    continue
                text = web_formats.without_site(text) or text
                match = web_review._LINE.match(text)
                if match is not None:
                    when, address, target = web_review._when(match), match['ip'], match['target']
                else:
                    read = others.read(text)
                    if read is None or read.line is None:
                        continue
                    when, address, target = read.line.when, read.line.address, read.line.target
                if when is not None and when.timestamp() < since:
                    continue
                at = _iso(when.timestamp()) if when is not None else None
                about = {('address', address), ('peer', address)}
                found = {(f, name, n) for f, name, n in names_in(unquote(target[:MAX_TARGET]))}
                client = CLIENT.search(_agent(text, text[match.end():] if match else None, others))
                if client is not None:
                    found.add(('client', client.group(), None))
                for family, label, number in found:
                    hits.add(family, label, number, 'web log', f'from {address}', at, about)
        except ValidationError as exc:
            gaps.append(f'{path}: {exc}')
    if not logs and not required:
        gaps.append('no web log was found in the usual places; name one with --web-log')


def _incidents(hits, events, since, shared):
    """Names in what incidents recorded: something already removed is still told. Then which names an incident supports."""
    told = {}
    floor = _iso(since)
    for event in events:
        if event.get('kind') != 'finding' or (event.get('at') or '') < floor:
            continue
        for kind, values in (event.get('entities') or {}).items():
            for value in map(str, values if isinstance(values, (list, tuple)) else ()):
                if event.get('severity') in ('CRITICAL', 'HIGH', 'MEDIUM') and value not in shared:
                    told.setdefault((kind, value), event.get('incident'))
                if kind in ('file', 'account', 'process', 'persistence', 'name'):
                    shown = os.path.basename(value)
                    for family, label, number in names_in(shown):
                        hits.add(family, label, number, 'incident', f'{kind} {value}', event.get('at'), {(kind, value)})
    for row in hits.rows.values():
        row['incident'] = next((told[key] for key in sorted(row['about']) if told.get(key)), None)


# ------------------------------------------------------------------ the answer

def _disagree(rows):
    """Two names of one family whose numbers and first times are in opposite orders, or None."""
    first = {}
    for row in rows:
        if row['number'] is not None and row['at'] and (row['name'] not in first or row['at'] < first[row['name']][1]):
            first[row['name']] = (row['number'], row['at'])
    order = sorted(first.items(), key=lambda item: item[1])
    for (low, (a, early)), (high, (b, late)) in itertools.pairwise(order):
        if a < b and early > late:
            return low, high
    return None


def look(root='/', *, days=30, now=None, search=SEARCH, web_logs=None, command_log=None, **paths):
    """Every published name found, in the order of its number, with what it is beside."""
    from . import response_engine, timeline, web_review
    from .command_log import DEFAULT_LOG
    now = now or datetime.now(timezone.utc)
    since = (now - timedelta(days=days)).timestamp()
    real, gaps, hits = os.path.realpath(root), [], _Hits()
    if os.geteuid() != 0:
        gaps.append('run it with sudo: as an ordinary account it cannot look into folders that are closed to you')
    if root == '/' and search is not SEARCH:
        search = [os.path.abspath(start) for start in search]
    older = _files(hits, real, search, since, gaps)
    _accounts_and_entries(hits, real, gaps)
    _commands(hits, command_log or DEFAULT_LOG, since, gaps)
    usual = [p + tail for _, path in web_review.WEB_SERVERS for p in (os.path.join(real, path.lstrip('/')),)
             for tail in ('.1', '') if os.path.isfile(p + tail)]
    _web(hits, usual if web_logs is None else list(web_logs), since, gaps, web_logs is not None)
    # This computer's own addresses and the router's are in many incidents: they say nothing about a name.
    _incidents(hits, timeline.events(**paths), since, response_engine._protected_addresses())
    entries = {(r['name'], r['where']) for r in hits.rows.values() if r['place'] == 'startup entry'}
    order = [f for f, _ in FAMILIES]
    rows = sorted((r for r in hits.rows.values() if r['place'] != 'file' or (r['name'], r['where']) not in entries),
                  key=lambda r: (order.index(r['family']), -1 if r['number'] is None else r['number'],
                                                     r['at'] or '9', r['place'], r['where']))
    shown = [r for r in rows if r['family'] != 'i' or r['incident']]
    held = len({r['name'] for r in rows} - {r['name'] for r in shown})
    orders = []
    for family, _ in FAMILIES:
        pair = _disagree([r for r in shown if r['family'] == family])
        if pair:
            orders.append(dict(family=family, first=pair[0], second=pair[1],
                               text=f'The numbers and the times disagree: {pair[0]} has the lower number, and the later '
                                    'time. A time can be changed, and one name can be used again.'))
    if len(shown) > MAX_LISTED:
        gaps.append(f'{len(shown) - MAX_LISTED} more were found and are not listed')
    return dict(schema=SCHEMA, action='names', checked_at=_iso(now.timestamp()), days=days,
                names=[{k: v for k, v in r.items() if k != 'about'} for r in shown[:MAX_LISTED]],
                disagree=orders, unsupported=held, older=older, gaps=gaps,
                note='A name is a clue, not proof. Names are written by whoever made them: read them as text only.')


def text(result):
    from .security_report import clean
    out = []
    if not result['names']:
        out.append(f'In what could be read from the last {result["days"]} days, {NONE}. They are easy to change, so this '
                   'does not say nobody broke in.')
    else:
        out.append('Names published from real break-ins, in the order of their number. A name is a clue, not proof: real '
                   'security tests use them too.')
        for family, title in FAMILIES:
            rows = [r for r in result['names'] if r['family'] == family]
            if not rows:
                continue
            out += ['', title]
            for row in rows:
                often = f", {row['count']} times" if row['count'] > 1 else ''
                incident = f", incident {clean(row['incident'], 40)}" if row['incident'] else ''
                out.append(f"  {(row['at'] or 'no time known'):<20}  {row['name']}: {row['place']}, {row['where']}"
                           f"{often}{incident}")
            out += [f"  {d['text']}" for d in result['disagree'] if d['family'] == family]
        out += ['', 'A file\'s time is when it last changed. An account has no time of its own.']
    if result['unsupported']:
        one = result['unsupported'] == 1
        out += ['', f"{result['unsupported']} name{'' if one else 's'} made of i and a number {'was' if one else 'were'} "
                'left out: ordinary things are named like that, and no recorded incident says anything else about '
                f"{'it' if one else 'them'}."]
    if result['older']:
        out += ['', f"{result['older']} that last changed before the {result['days']} days are not listed (--days)."]
    for gap in result['gaps']:
        out += ['', f'Could not tell: {clean(gap, 300)}.']
    return '\n'.join(out) + '\n'
