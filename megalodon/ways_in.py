"""The map from your network to root: network, firewall, port, program, account, root.

It is drawn from what three checks last kept: the open doors with their firewall answers (`megalodon doors`), who can become
root (`megalodon access`) and the SSH keys that open this computer (`megalodon keys`). Nothing is opened, probed or changed
to draw it. A result that is missing, old or incomplete is a gap with its age, never a step that looks safe.

`build` gives one bounded document: the boxes and lines with their places, and the same facts as a table. The HUD draws it
(dashboard_ways_in) and so does the report's page (`html` here), since root's results can be read by root only.
"""
from __future__ import annotations

from datetime import datetime, timezone
from html import escape
import os
import re

SCHEMA = 'megalodon-ways-in-v1'
STATES = ('ready', 'elsewhere')
LEVELS = ('first', 'look', 'unknown', 'plain', 'stopped')          # worst first
LEVEL_WORDS = dict(first='Close first', look='Look at this', unknown='Not known', plain='No open way seen',
                   stopped='Stopped')
COLUMNS = ('Network', 'Firewall', 'Port', 'Program', 'Account', 'Root')
READ_STATES = ('fresh', 'old', 'missing')
CHECKS = (('doors', 'Open doors'), ('access', 'Who can become root'), ('keys', 'Keys that open this computer'))
MAX_AGE_HOURS = 3                   # each of these runs every hour: three missed runs and a result is old
MAX_PORTS = 10
MAX_ACCOUNTS = 12
MAX_SLOTS = max(MAX_PORTS, MAX_ACCOUNTS)
MAX_TITLE, MAX_TEXT, MAX_NOTE = 60, 160, 400
NOT_DRAWN = ('Not drawn: signing in with a password, UDP ports, flaws in the programs themselves, and what your router lets in '
             'from the internet.')
FRONT = dict(blocked=('Blocked', 'It refuses your network'), allowed=('Lets it in', 'Nothing stops your network'),
             some=('Some addresses', 'Only some can reach it'), no_firewall=('No firewall', 'Nothing is in front of it'),
             not_known=('Not known', 'Its rules could not be followed'))
_MOST_OPEN = ('blocked', 'some', 'not_known', 'allowed', 'no_firewall')
# Open doors that hand over the account the program runs as. The others hand over what the program holds.
GIVES_ACCOUNT = frozenset({'OPEN_CODE_RUNNER', 'OPEN_REMOTE_DESKTOP'})
SSH_PROGRAMS = frozenset({'sshd', 'sshd-session'})
_CONTROL = re.compile(r'[\x00-\x1f\x7f\u2028\u2029]')


def _cut(value, limit):
    value = _CONTROL.sub(' ', str(value)).strip()
    return value if len(value) <= limit else value[:limit - 1].rstrip() + '…'


def _step(title, text='', gap=False):
    return dict(title=_cut(title, MAX_TITLE) or 'Not known', text=_cut(text, MAX_TEXT), gap=bool(gap))


def _rows(value):
    return [row for row in value if isinstance(row, dict)] if isinstance(value, list) else []


def _port(value):
    return value if type(value) is int and 0 < value < 65536 else None


# ------------------------------------------------------------------ what was read, and how old it is

def _ago(hours):
    if hours < 1 / 60:
        return 'just now'
    number, unit = (round(hours * 60), 'minute') if hours < 1 else (int(hours), 'hour') if hours < 48 else \
        (int(hours // 24), 'day')
    return f'{number} {unit}' + ('' if number == 1 else 's') + ' ago'


def _read(name, title, record, now):
    """(the result or None, what to show of it, why it cannot be relied on or None)."""
    shown = dict(check=name, title=title, at=None, state='missing', text='Never ran', command=f'megalodon {name} check',
                 gap=None)
    if not isinstance(record, dict):
        return None, shown, 'Not checked yet'
    result = record.get('result')
    if record.get('error') or not isinstance(result, dict):
        shown['text'] = 'Its result cannot be read' if record.get('error') else 'Its last run failed'
        return None, shown, shown['text']
    try:
        at = datetime.strptime(record['at'], '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=timezone.utc)
    except (KeyError, TypeError, ValueError):
        shown['text'] = 'Its result has no time'
        return None, shown, shown['text']
    hours = (now - at).total_seconds() / 3600
    gaps = [gap for gap in result.get('gaps') or [] if isinstance(gap, str)]
    shown.update(at=record['at'], state='fresh', text=f'Read {_ago(max(hours, 0))}', gap=_cut(gaps[0], MAX_NOTE) if gaps else None)
    if hours > MAX_AGE_HOURS or hours < -0.1:
        shown['state'] = 'old'
        why = f'Last read {_ago(hours)}' if hours > 0 else 'Its time is in the future'
        shown['text'] = why
        return result, shown, why
    return result, shown, None


# ------------------------------------------------------------------ each step

def _front(said, old):
    if old:
        return 'not_known', _step('Not known', old, True)
    answer = said.get('answer') if isinstance(said, dict) and said.get('answer') in FRONT else 'not_known'
    title, usual = FRONT[answer]
    note = said.get('text') if isinstance(said, dict) and isinstance(said.get('text'), str) else ''
    note = note.split(': ', 1)[1] if ': ' in note else usual
    return answer, _step(title, note[:1].upper() + note[1:], answer == 'not_known')


def _more_open(a, b):
    """The more open of two answers for one port: what one says is let in, the other does not take back."""
    def rank(said):
        return _MOST_OPEN.index(said['answer']) if isinstance(said, dict) and said.get('answer') in _MOST_OPEN else 2
    return b if a is None or rank(b) > rank(a) else a


class _Root:
    """What each account gets of root, from the access check's result."""

    def __init__(self, result, why):
        self.why, self.gaps = why, bool(result and result.get('gaps'))
        self.ways = _rows((result or {}).get('ways'))
        # A finding goes once its owner marks it as intended, and the password is empty all the same.
        empty = (result or {}).get('open_to_all')
        self.empty = {name for name in empty if isinstance(name, str)} if isinstance(empty, list) else \
            {f.get('account') for f in _rows((result or {}).get('findings')) if f.get('rule_id') == 'EMPTY_PASSWORD'}

    def of(self, name, uid=None):
        """(at once?, the step)."""
        if name == 'root' or uid == 0:
            return True, _step('At once', 'It is root')
        if name is None:
            return False, _step('Not known', 'The account is not known', True)
        if self.why:
            return False, _step('Not known', self.why, True)
        found = {}
        for way in self.ways:
            if way.get('account') not in (name, 'ALL') or (way.get('account') == 'ALL' and name in (way.get('except') or ())):
                continue
            by, what = way.get('by'), way.get('allows')
            if way.get('judgement') == 'command':
                found.setdefault('some', _step('Some commands', f'sudo lets it run {what} as root. Not judged'))
            elif by == 'sudo' and way.get('password') != 'none' and \
                    (name not in self.empty or way.get('judgement') == 'needs_root_password'):
                whose = "root's" if way.get('judgement') == 'needs_root_password' or way.get('password') == 'root' else 'its own'
                found.setdefault('asks', _step('With a password', f'sudo asks for {whose} password'))
            else:
                text = {'group': f'In the {what} group, which is as good as root', 'socket': f'Can write {what}',
                        'account': 'Its user number is 0, so it is root'}.get(by) or \
                    (f'sudo lets it run {"everything" if what == "ALL" else what}, and '
                     + ('its password is empty' if name in self.empty and way.get('password') != 'none' else 'asks for no password'))
                return True, _step('At once', text)
        if self.gaps:
            return False, _step('Not known', 'The check could not read everything', True)
        return False, found.get('asks') or found.get('some') or _step('No way seen', 'No sudo rule or group')


def _key_step(rows):
    """What is said of the keys that open one account."""
    from .login_keys import use
    first = next((row for row in rows if not row.get('limits')), rows[0])
    try:
        text = f'{"Key " + chr(8220) + str(first["name"]) + chr(8221) if first.get("name") else "A key with no name"}, {use(first)}'
    except (KeyError, TypeError):
        text = 'A key'
    limited = [word for word, name in (('from some addresses only', 'from'), ('to run one command only', 'command'))
               if all(isinstance(row.get('limits'), dict) and name in row['limits'] for row in rows)]
    return text + (f', {" and ".join(limited)}' if limited else '') + (f', and {len(rows) - 1} more' if len(rows) > 1 else '')


def _key_programs(result):
    named = (result or {}).get('key_programs')
    return [name for name in named if isinstance(name, str)] if isinstance(named, list) else []


def _ssh_accounts(result, why, root):
    """[(the account's step, is it root, at once?, its root step or None, limited?)] for the keys that sign in."""
    unknown = _step('Not known', 'Which account is not known', True)
    if why:
        return [(_step('Not known', why, True), False, False, unknown, False)]
    opened = {}
    for row in _rows(result.get('keys')):
        if row.get('opens') is True and isinstance(row.get('account'), str):
            opened.setdefault(row['account'], []).append(row)
    found = []
    for name, rows in opened.items():
        if name == 'any':
            found.append((_step('Any account', 'A signing key: what it signs can open any'), False, True,
                          _step('Not known', 'It depends on the account', True), False))
            continue
        uid = rows[0].get('uid')
        at_once, step = root.of(name, uid)
        limited = all(isinstance(row.get('limits'), dict) and {'from', 'command'} & set(row['limits']) for row in rows)
        found.append((_step(name, _key_step(rows)), name == 'root' or uid == 0, at_once, step, limited))
    if programs := _key_programs(result):
        found.append((_step('Other accounts', f'Keys also come from a program, {programs[0]}, and are not listed', True), False,
                      False, unknown, False))
    if result.get('gaps'):
        found.append((_step('Other accounts', 'Not every key file could be read', True), False, False, unknown, False))
    return found or [(_step('No key', 'No key signs in here'), False, False, None, False)]


def _level(answer, steps, base):
    if answer == 'blocked':
        return 'stopped'
    if base == 'first' and answer == 'some':
        return 'look'
    return 'unknown' if base == 'plain' and any(step and step['gap'] for step in steps) else base


# ------------------------------------------------------------------ the ways in

def _ways(doors, doors_old, keys, keys_why, root):
    """Every way in: dict(level, port number, and the steps firewall, port, program, account, root)."""
    ports = {}
    for row in _rows(doors.get('listening')):
        if _port(row.get('port')):
            ports[row['port']] = dict(program=row.get('program') if isinstance(row.get('program'), str) else None,
                                      accounts=[name for name in row.get('accounts') or [] if isinstance(name, str)])
    front = doors.get('firewall') if isinstance(doors.get('firewall'), dict) else {}
    answers = {}
    for name, said in (front.get('ports') or {}).items() if isinstance(front.get('ports'), dict) else ():
        kind, _, number = name.partition(':')
        if kind == 'tcp' and number.isdigit() and _port(int(number)):
            answers[int(number)] = said
            ports.setdefault(int(number), dict(program=None, accounts=[]))
    for said in _rows(front.get('published')):
        number = _port(said.get('port'))
        if said.get('protocol') == 'tcp' and number:
            answers[number] = _more_open(answers.get(number), said)
            to = next(iter(said.get('to') or []), None)
            ports[number] = dict(container=f'Sent on to {to}' if to else 'Sent on by the firewall', program=None, accounts=[])
    opened = {row['port']: row.get('rule_id') for row in _rows(doors.get('findings'))
              if _port(row.get('port')) and row.get('rule_id') != 'ROOT_CODE_RUNNER_LOCAL'}
    chosen = {}
    for row in _rows(doors.get('allowed')):
        number = str(row.get('key')).rsplit(':', 1)[-1]
        if number.isdigit():
            chosen[int(number)] = row.get('rule_id')
    asks = {int(number) for key in doors.get('closed') or [] if (number := str(key).rsplit(':', 1)[-1]).isdigit()}
    not_asked = {number for number in doors.get('not_asked') or [] if _port(number)} if isinstance(
        doors.get('not_asked'), list) else set()
    gaps = ' '.join(gap for gap in doors.get('gaps') or [] if isinstance(gap, str))
    found = []
    for number, held in ports.items():
        answer, wall = _front(answers.get(number), doors_old)
        rule = opened.get(number) or chosen.get(number)
        name = os.path.basename(held['program'] or '')
        if rule == 'REMOTE_CONTROL_UNVERIFIED':
            door, base = ('Whether it asks for a password is not known', True), 'look'
        elif rule:
            door, base = ('Asks for no password' + (', as you chose' if number not in opened else ''), False), 'look'
        elif number in asks:
            door, base = ('Asks for a password', False), 'plain'
        else:
            unasked = number in not_asked or re.search(rf'\b{number}\b', gaps) is not None
            door, base = ('Whether it asks for a password is not known' if unasked else 'No open door seen', unasked), 'plain'
        gives = rule in GIVES_ACCOUNT
        if not rule and (name in SSH_PROGRAMS or (number == 22 and name in ('systemd', ''))) and not held.get('container'):
            people = _ssh_accounts(keys or {}, keys_why, root)
            count = sum(row.get('opens') is True for row in _rows((keys or {}).get('keys')))
            program = _step('SSH server', 'Which keys sign in is not known' if keys_why else
                            'Not every key that can sign in is known' if (keys or {}).get('gaps') or _key_programs(keys) else
                            f'{count} key{"" if count == 1 else "s"} can sign in', bool(doors_old))
            links = [(person, None if step is None else step, 'plain' if step is None else
                      ('look' if limited else 'first') if is_root else 'look' if at_once else 'plain')
                     for person, is_root, at_once, step, limited in people]
        elif held.get('container'):
            program = _step('A container', held['container'] + ('. ' + door[0] if rule else ''), bool(doors_old))
            links = [(_step('Not known', 'Inside the container', True), _step('Not known', 'Containers are not judged', True),
                      base)]
        else:
            program = _step(name, door[0], door[1] or doors_old) if name else \
                _step('Not known', 'Which program it is cannot be seen', True)
            links = []
            for person in held['accounts'] or [None]:
                at_once, step = root.of(person)
                links.append((_step(person, 'The program runs as it') if person else
                              _step('Not known', 'Which account it runs as cannot be seen', True), step,
                              'first' if gives and at_once else base))
        port = _step(f'Port {number}', 'TCP', bool(doors_old))
        if answer == 'blocked':
            links = [(None, None, 'plain')]
        for person, step, level in links:
            found.append(dict(level=_level(answer, (wall, port, program, person, step), level), number=number, firewall=wall,
                              port=port, program=program, account=person, root=step))
    found.sort(key=lambda way: (LEVELS.index(way['level']), way['number'], (way['account'] or {}).get('title', '')))
    return found


def _fit(ways):
    """The ways that fit the picture, worst first, and how many are left out."""
    ports, people, kept = set(), set(), []
    for way in ways:
        person = way['account'] and _named(way['account'])
        if len(ports | {way['number']}) > MAX_PORTS or (person and len(people | {person}) > MAX_ACCOUNTS):
            continue
        ports.add(way['number'])
        people |= {person} if person else set()
        kept.append(way)
    return kept, len(ways) - len(kept)


def _named(step):
    """An account is one box however it is reached; what is not known is a box for each reason."""
    return step['title'], step['text'] if step['gap'] else ''


# ------------------------------------------------------------------ where each box and line goes

def _draw(ways):
    """(boxes, lines, rows high). A box is dict(column, slot, span, level, gap, title, text), a line dict(column, a, b,
    level, gap): from row `a` of its column to row `b` of the next."""
    if not ways:
        return [], [], 0
    worst = {}

    def note(key, level):
        worst[key] = min(worst.get(key, 'stopped'), level, key=LEVELS.index)
    rows, people, ends = {}, {}, {}
    for way in ways:
        rows.setdefault(way['number'], way)
        note(('row', way['number']), way['level'])
        if way['account']:
            person = _named(way['account'])
            kept = people.setdefault(person, dict(way['account'], root=way['root']))
            if 'Key' in way['account']['text'] or 'key' in way['account']['text']:
                kept['text'] = way['account']['text']
            note(('person', person), way['level'])
            if way['root']:
                end = way['root']['title'], way['root']['text']
                ends.setdefault(end, way['root'])
                # A box for an account that gets nothing of root warns of nothing, however it is reached.
                level = way['level'] if way['root']['title'] == 'At once' or way['root']['gap'] else 'plain'
                note(('end', end), level)
                note(('last', person), level)
    order = list(ends)
    order.sort(key=lambda end: LEVELS.index(worst['end', end]))

    def place(person):
        end = people[person]['root']
        where = len(order) if end is None else order.index((end['title'], end['text']))
        return where, LEVELS.index(worst['person', person])
    slots = {person: slot for slot, person in enumerate(sorted(people, key=place))}
    high = max(len(rows), len(people))
    boxes = [dict(column=0, slot=0, span=high, level='plain', gap=False, title='Your network', text='Any device on it can try')]
    lines = []
    for slot, (number, way) in enumerate(rows.items()):
        level = worst['row', number]
        lines.append(dict(column=0, a=slot, b=slot, level=level, gap=False))
        for column, name in enumerate(('firewall', 'port', 'program'), 1):
            boxes.append(dict(way[name], column=column, slot=slot, span=1, level=level if level != 'stopped' or column == 1
                              else 'plain'))
        if level != 'stopped':
            lines += [dict(column=column, a=slot, b=slot, level=level, gap=way['firewall']['gap'] or way['program']['gap'])
                      for column in (1, 2)]
    for person, slot in slots.items():
        step = people[person]
        boxes.append(dict(title=step['title'], text=step['text'], gap=step['gap'], column=4, slot=slot, span=1,
                          level=worst['person', person]))
        if step['root']:
            lines.append(dict(column=4, a=slot, b=slot, level=worst['last', person], gap=step['root']['gap']))
    for end, step in ends.items():
        held = sorted(slots[person] for person in people if people[person]['root'] == step)
        if held:
            boxes.append(dict(step, column=5, slot=held[0], span=held[-1] - held[0] + 1, level=worst['end', end]))
    place_of = {number: slot for slot, number in enumerate(rows)}
    lines += [dict(column=3, a=place_of[way['number']], b=slots[_named(way['account'])], level=way['level'],
                   gap=way['account']['gap']) for way in ways if way['account']]
    lines.sort(key=lambda line: -LEVELS.index(line['level']))       # the worst is drawn last, on top
    return boxes, lines, high


# ------------------------------------------------------------------ the document

def _headline(ways, gaps, drawn):
    first, look = (sum(way['level'] == level for way in ways) for level in ('first', 'look'))
    if not drawn:
        return 'The map cannot be drawn yet: the open doors have not been checked'
    if first:
        said = 'One way leads' if first == 1 else f'{first} ways lead'
        said += ' from your network to root'
    elif look:
        said = f'No way straight to root was seen, and {look} to look at'
    else:
        said = 'No way from your network to root was seen'
    return said + ('. Some steps are not known' if gaps else '')


def build(*, folder=None, now=None, records=None, program='megalodon'):
    """The map from the results kept in `folder` (this account's own by default)."""
    from . import results
    now = now or datetime.now(timezone.utc)
    if records is None:
        records = {name: results.last(name, folder=folder) for name, _ in CHECKS}
    got = {name: _read(name, title, records.get(name), now) for name, title in CHECKS}
    for _, shown, _ in got.values():
        shown['command'] = f'{program} {shown["check"]} check'
    doors, _, doors_why = got['doors']
    root = _Root(got['access'][0], got['access'][2])
    ways = _ways(doors, doors_why, got['keys'][0], got['keys'][2], root) if doors is not None else []
    shown, more = _fit(ways)
    boxes, lines, high = _draw(shown)
    read = [got[name][1] for name, _ in CHECKS]
    gaps = any(item['state'] != 'fresh' or item['gap'] for item in read) or \
        any(step and step['gap'] for way in ways for step in (way[n] for n in ('firewall', 'port', 'program', 'account', 'root')))
    return dict(schema=SCHEMA, state='ready', action_authority='none', generated_at=now.strftime('%Y-%m-%dT%H:%M:%SZ'),
                headline=_headline(ways, gaps, doors is not None), gaps=gaps, slots=high, boxes=boxes, lines=lines,
                ways=[{key: way[key] for key in ('level', 'firewall', 'port', 'program', 'account', 'root')} for way in shown],
                more=more, read=read, note=NOT_DRAWN, command=None)


def for_hud():
    """The map for the HUD, from this account's own results; where root runs the checks and this account has none that are
    fresh, the command that draws root's."""
    from . import security_report
    built = build()
    if all(item['state'] != 'fresh' for item in built['read']):
        system = os.geteuid() == 0
        elsewhere = None if system else security_report._root_schedule(system)
        if elsewhere:
            return dict(built, state='elsewhere', headline='Root keeps these results where this account cannot read them',
                        gaps=True, slots=0, boxes=[], lines=[], ways=[], more=0,
                        command=_cut(f'{elsewhere["command"]} --format html --output report.html', MAX_NOTE))
    return built


# ------------------------------------------------------------------ the report's page

WIDTH, GAP, ROW, HIGH, TOP = 156, 34, 92, 78, 34
STYLE = '''
.ways{overflow-x:auto;margin:12px 0}.ways:focus-visible{outline:3px solid #b26b00;outline-offset:3px}
.ways svg{width:100%;min-width:880px;height:auto}.ways svg text{font:13px system-ui,sans-serif;fill:currentColor}.ways svg .t{font-weight:700}
.ways rect{fill:none;stroke:currentColor;stroke-opacity:.45}.ways path{fill:none;stroke:currentColor;stroke-opacity:.5;stroke-width:2}
.ways .first{stroke:#c62839;stroke-opacity:1}.ways rect.first{stroke-width:3}.ways path.first{stroke-width:5}
.ways .look{stroke:#b26b00;stroke-opacity:1}.ways .gap{stroke-dasharray:6 5;stroke-opacity:1}
.waytable{width:100%;border-collapse:collapse}.waytable th,.waytable td{text-align:left;vertical-align:top;padding:6px 8px;overflow-wrap:anywhere}
@media(max-width:700px){.ways{display:none}.waytable,.waytable tbody,.waytable tr,.waytable td{display:block}
.waytable thead{position:absolute;clip-path:inset(50%);width:1px;height:1px;overflow:hidden}.waytable tr{padding:10px 0}
.waytable td{padding:2px 0}.waytable td::before{content:attr(data-label) ": ";font-weight:700}}
'''


def _wrap(text, size, most):
    """Words in lines of `size` characters, the last cut with an ellipsis: SVG text does not wrap by itself."""
    lines, line = [], ''
    for word in text.split():
        if line and len(line) + 1 + len(word) > size:
            lines.append(line)
            line = ''
        line = f'{line} {word}'.strip()
    lines = [each if len(each) <= size else each[:size - 1] + '…' for each in [*lines, line] if each]
    return lines if len(lines) <= most else [*lines[:most - 1], lines[most - 1][:size - 1].rstrip() + '…']


def _svg(built):
    wide, tall = 6 * WIDTH + 5 * GAP, TOP + built['slots'] * ROW
    out = [f'<text class="t" x="{column * (WIDTH + GAP) + 2}" y="16">{name}</text>' for column, name in enumerate(COLUMNS)]
    for line in built['lines']:
        x, end = line['column'] * (WIDTH + GAP) + WIDTH, (line['column'] + 1) * (WIDTH + GAP)
        a, b = (TOP + line[name] * ROW + HIGH / 2 for name in 'ab')
        out.append(f'<path class="{line["level"]}{" gap" if line["gap"] else ""}" d="M{x} {a} C{x + 18} {a} {end - 18} {b} {end} {b}"/>')
    for box in built['boxes']:
        x, y = box['column'] * (WIDTH + GAP), TOP + box['slot'] * ROW
        high = HIGH + (box['span'] - 1) * ROW
        words = [('t', part) for part in _wrap(box['title'], 19, 1)] + [('s', part) for part in _wrap(box['text'], 22, 3)]
        top = y + high / 2 - (len(words) - 1) * 8 + 4
        out.append(f'<rect class="{box["level"]}{" gap" if box["gap"] else ""}" x="{x + 1.5}" y="{y + 1.5}" width="{WIDTH - 3}" '
                   f'height="{high - 3}" rx="9"/>' + ''.join(
                       f'<text class="{kind}" x="{x + 10}" y="{top + index * 16:g}">{escape(part)}</text>'
                       for index, (kind, part) in enumerate(words)))
    return (f'<svg role="img" aria-label="{escape(built["headline"])}. The table below has the same facts." width="{wide}" '
            f'height="{tall}" viewBox="0 0 {wide} {tall}">{"".join(out)}</svg>')


def cell(step):
    """One step in the table, in words."""
    return 'Not reached' if step is None else step['title'] + (f'. {step["text"]}' if step['text'] else '')


def lines(built):
    """The map in the report's text: its headline and the ways to look at. The page draws it."""
    shown = [way for way in built['ways'] if way['level'] in ('first', 'look')]
    return [f'{built["headline"]}.',
            *(f'  {LEVEL_WORDS[way["level"]]}: ' + ' > '.join(cell(way[name]) for name in
                                                            ('firewall', 'port', 'program', 'account', 'root')) for way in shown[:5]),
            *([f'  {len(shown) - 5} more like these.'] if len(shown) > 5 else []), '  `--format html --output report.html` draws it.']


def html(built):
    """The map as a part of the report's page, which allows no script."""
    rows = ''.join('<tr>' + f'<td data-label="What to do">{LEVEL_WORDS[way["level"]]}</td>'
                   + ''.join(f'<td data-label="{label}">{escape(cell(way[name]))}</td>' for label, name in
                             zip(COLUMNS[1:], ('firewall', 'port', 'program', 'account', 'root'), strict=True)) + '</tr>'
                   for way in built['ways'])
    table = ('<table class="waytable"><thead><tr><th scope="col">What to do</th>'
             + ''.join(f'<th scope="col">{name}</th>' for name in COLUMNS[1:]) + f'</tr></thead><tbody>{rows}</tbody></table>') \
        if rows else ''
    return ('<section class="card body" aria-labelledby="ways"><h2 id="ways" style="margin-top:12px">From your network to root</h2>'
            f'<p><strong>{escape(built["headline"])}.</strong></p>'
            + ('<p class="soft">A thick line is a way to close first. A dashed box or line is not known.</p>'
               f'<div class="ways" role="region" aria-label="Map from your network to root" tabindex="0">{_svg(built)}</div>' if rows else '')
            + table + (f'<p class="soft">{built["more"]} more left out, none worse than the last one here.</p>' if built['more'] else '')
            + '<p class="soft">' + ' '.join(
                escape(f'{item["title"]}: {item["text"].lower()}' + (f' ({item["gap"]})' if item['gap'] else '')
                       + (f', run {item["command"]}' if item['state'] != 'fresh' else '') + '.') for item in built['read'])
            + f' {escape(built["note"])} Nothing was opened or tried to draw this.</p></section>')
