"""Successful logins that do not fit: the attacker who already has a valid password or key.

Failed logins are counted by the auth review. The breach is usually the login
that succeeds (ATT&CK T1078): from a network the account never used, with an
SSH key never seen before, at an hour it never logs in, as a service account
that never logs in at all, or followed by sudo from someone who never used it.
`megalodon logins learn` builds a baseline from past logs; `check` reports new
logins that do not fit it.

Input: /var/log/auth.log or /var/log/secure, journal output piped in
(`journalctl -o short-iso`), or /var/log/wtmp when there is no text log.
Read-only.
"""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta, timezone
import hashlib
import ipaddress
import json
import math
import os
from pathlib import Path
import pwd
import re
import stat
import struct
import tempfile

from .auth_review import _CLASSIC, _IP, _ISO, SyslogWatch, _Clock, _address, _clean_user, read_lines

SCHEMA = 'megalodon-login-watch-v1'
REPORT_SCHEMA = 'megalodon-login-report-v1'
DEFAULT_MANIFEST = '~/.config/megalodon/logins.json'
DEFAULT_CURSOR = '~/.local/state/megalodon/logins-cursor.json'
LOGS = ('/var/log/auth.log', '/var/log/secure')
WTMP = '/var/log/wtmp'
WTMP_UNREAD = 'older ones were not'
MAX_MANIFEST_BYTES = 16 * 1024 * 1024
MAX_USERS = 4096
MAX_PER_USER = 512
MIN_LOGINS_FOR_HOURS = 20
# Hours are on a clock face, so 23:50 sits next to 00:10. The baseline keeps a count per clock hour; a login is
# weighed against them with a von Mises kernel (the circle's normal curve) spread over each hour it counts, so a login
# at 07:58 by an account that logs in from 08:00 is not reported because it fell on the wrong side of a bin edge.
# HOUR_KAPPA sets the kernel's width: one login an hour away still counts a quarter (exp(kappa*(cos(2pi/24)-1)) = 1/4).
# A login is unusual when the kernel finds less than HOUR_SUPPORT logins' worth of weight around it.
HOUR_KAPPA = math.log(4) / (1 - math.cos(2 * math.pi / 24))
HOUR_SUPPORT = 1.0
# LOGIN_NEW_SOURCE and Good-Turing: an account's chance that its next remote login comes from a network it never used
# is about N1 / n, its networks seen in exactly one login over all its counted remote logins. An account that has
# logged in remotely this many times and still reaches a new network more often than ROAMING_MASS roams (a laptop, a
# phone on mobile data), so its new network is MEDIUM; one that stays on a few networks keeps HIGH.
ROAMING_MIN_LOGINS = 30
ROAMING_MASS = 0.05
_HOUR_STEPS = 12  # each counted hour is spread over twelve five-minute points
RANK = ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')
# The programs that refuse a login, wherever the system keeps them: /usr/sbin/nologin on Debian, /sbin/nologin on
# Fedora and Alpine, /usr/bin/nologin on Arch (its nobody, UID 65534, has it), a store path on NixOS.
NO_LOGIN_SHELLS = ('nologin', 'false')

_ACCEPTED = re.compile(
    r'Accepted (?P<method>[\w/-]+) for (?P<user>\S+) from ' + _IP + r' port \d+'
    r'(?: ssh2)?(?:: (?P<keytype>[\w-]+) (?P<fingerprint>SHA256:[A-Za-z0-9+/=]+))?')
_SUDO = re.compile(r'^\s*(?P<user>[^\s:]+) : (?P<rest>.*)$')
# sudo writes its fields in order: a refusal's reason, then HOST= (only with log_host), TTY= (only with a terminal),
# CHROOT=, PWD=, USER=, ..., COMMAND=. Each starts the line or follows "; ".
_FIELD = re.compile(r'(?:^|(?<=; ))(?:HOST|TTY|CHROOT|PWD|USER)=')
_RUNAS = re.compile(r'(?:^|(?<=; ))USER=(?P<target>[^\s;]+) ; ')
_COMMAND = re.compile(r'(?:^|(?<=; ))COMMAND=')
_SU = re.compile(r'pam_unix\(su(?:-l)?:session\): session opened for user (?P<target>[^\s(]+)(?:\(uid=\d+\))? '
                 r'by (?P<user>[^\s(]*)')

RULES = {
    'LOGIN_SERVICE_ACCOUNT': ('CRITICAL', ['T1078.003'],
                              'An account that should never log in (a system account, or one with no login '
                              'shell) logged in.'),
    'LOGIN_NEW_KEY': ('HIGH', ['T1098.004', 'T1078'],
                      'An account logged in with an SSH key it has never used: a key someone added, or a stolen '
                      'one.'),
    'LOGIN_NEW_SOURCE': ('HIGH', ['T1078'], 'An account logged in from a network it has never logged in from.'),
    'LOGIN_ROOT_REMOTE': ('HIGH', ['T1078.003'], 'root logged in over the network, which it never did before.'),
    'LOGIN_NEW_ACCOUNT': ('HIGH', ['T1078'], 'An account that has never logged in did.'),
    'SUDO_FIRST_USE': ('HIGH', ['T1548.003'], 'An account that never used sudo ran a command as another user.'),
    'LOGIN_NEW_METHOD': ('MEDIUM', ['T1078'], 'An account logged in a way it never has, such as by password '
                                              'when it always used a key.'),
    'LOGIN_UNUSUAL_HOUR': ('MEDIUM', ['T1078'], 'An account logged in at an hour it never logs in.'),
    'SUDO_NEW_TARGET': ('MEDIUM', ['T1548.003'], 'An account used sudo to act as a user it never did before.'),
    'SU_NEW': ('MEDIUM', ['T1548'], 'An account switched to another user with su for the first time.'),
}


class LoginError(ValueError):
    pass


def _now():
    return datetime.now(timezone.utc)


def _iso(moment):
    return moment.astimezone(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def _cursor_text(moment):
    """The cursor keeps microseconds: a whole-second cursor would leave a later fraction looking new forever."""
    return moment.astimezone(timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.%fZ')


def _cursor_time(text):
    """Read a cursor, with or without fractional seconds (older cursors have none)."""
    for layout in ('%Y-%m-%dT%H:%M:%S.%fZ', '%Y-%m-%dT%H:%M:%SZ'):
        try:
            return datetime.strptime(text, layout).replace(tzinfo=timezone.utc)
        except (TypeError, ValueError):
            continue
    raise LoginError(f'login cursor has an unreadable time: {text!r}')


def _network(address):
    parsed = ipaddress.ip_address(address)
    return str(ipaddress.ip_network(f'{parsed}/{24 if parsed.version == 4 else 48}', strict=False))


def _scope(address):
    parsed = ipaddress.ip_address(address)
    if parsed.is_loopback:
        return 'local'
    return 'public' if parsed.is_global else 'private'


# ------------------------------------------------------------------ reading events

def events_from_lines(lines, *, reference=None, form=None):
    """Successful logins, sudo and su from syslog or journal text. `form` is told of each line, read or not."""
    # Classic syslog stamps carry no zone: they are local time, as in the auth reviewer.
    reference = (reference or _now()).astimezone()
    clock = _Clock(reference)
    out = []
    for raw in lines:
        text = raw.decode('utf-8', 'replace').rstrip('\r\n') if isinstance(raw, bytes) else raw.rstrip('\r\n')
        match = _ISO.match(text)
        if match:
            when = clock.iso(match['stamp'])
        else:
            match = _CLASSIC.match(text)
            when = clock.classic(match['mon'], match['day'], match['time']) if match else None
            if when is not None and when.tzinfo is None:
                when = when.astimezone()
        if form is not None:
            form.strange(text) if match is None else form.message(when is not None, match['prog'])
        if match is None or when is None:
            continue
        program, message = match['prog'].rsplit('/', 1)[-1], match['msg']
        if program.startswith('sshd'):
            found = _ACCEPTED.match(message)            # from the start: a client's name can hold any text
            if found and _address(found['ip']):
                out.append(dict(kind='login', when=when, user=_clean_user(found['user']),
                                source=_address(found['ip']), method=found['method'],
                                key=found['fingerprint'], via='ssh'))
        elif program == 'sudo':
            found = _SUDO.match(message)
            readings = _sudo_use(found['rest']) if found else None
            if readings:
                # Each reading's command is kept from its own start, so the real one is never cut off by another's.
                targets = list(dict.fromkeys(target for target, _ in readings))
                commands = list(dict.fromkeys(command[:256] for _, command in readings))
                out.append(dict(kind='sudo', when=when, user=_clean_user(found['user']), target=targets[0],
                                targets=targets, command=commands[0],
                                **({'commands': commands} if len(commands) > 1 else {})))
        elif program in ('su', 'su-l'):
            found = _SU.search(message)
            if found and found['user']:
                out.append(dict(kind='su', when=when, user=_clean_user(found['user']),
                                target=_clean_user(found['target'])))
    return out


def _sudo_use(rest):
    """[(user it may have run as, command)] for a use of sudo, from what follows "user : "; None for a refusal.

    sudo writes why it refused before its first field: TTY=, or PWD= when there is no terminal (cron, `ssh host
    sudo ...`). The folder and the command come after, and the user chose them: either can hold "; USER=x ; " or
    "; COMMAND=". So each USER= field and the first COMMAND= field after it is a way to read the line, and the real
    one is among them: a plain line has one. A COMMAND= field before every USER= field is the folder's.

    Any text before the first field is a reason, whatever it says: besides wrong passwords and `NOT in sudoers`, sudo
    refuses with `a password is required` (`sudo -n`), `user NOT authorized on host`, `authentication disabled` and
    others. A use of sudo starts with its first field."""
    start = _FIELD.search(rest)
    if start is None or rest[:start.start()].strip():
        return None
    fields = rest[start.start():]
    readings = []
    for found in _RUNAS.finditer(fields):
        command = _COMMAND.search(fields, found.end())
        if command:
            readings.append((_clean_user(found['target']), fields[command.end():]))
    return readings or None


UTMP_FORMAT = '<h2xi32s4s32s256shhiii16s20x'


def events_from_wtmp(path=WTMP, *, reference=None, gaps=None):
    """Logins recorded in wtmp (any login, without method or key).

    A record dated more than a day after `reference` (now) is left out, as a log line is: written while the clock
    was set years ahead, it would hold the cursor there and every real login after it would go unread."""
    latest = (reference or _now()) + timedelta(days=1)
    size = struct.calcsize(UTMP_FORMAT)
    keep = size * 200000                # the last 200,000 records; the rest of the file is not read into memory
    try:
        with open(path, 'rb') as stream:
            if stream.seekable():
                end = stream.seek(0, os.SEEK_END)
                stream.seek(max(0, end - keep))
                data = stream.read(keep)
                skipped = max(0, end - keep) // size
            else:
                whole = stream.read()
                data, skipped = whole[-keep:], max(0, len(whole) - keep) // size
    except OSError as exc:
        raise LoginError(f'{path} cannot be read: {exc.strerror}') from None
    if skipped and gaps is not None:
        gaps.append(f'{path}: only its last 200,000 records were read; {skipped} {WTMP_UNREAD}')
    out = []
    for offset in range(len(data) % size, len(data) - size + 1, size):
        kind, _pid, line, _, user, host, _, _, _, seconds, _, address = struct.unpack_from(UTMP_FORMAT, data, offset)
        if kind != 7 or not seconds:
            continue
        when = datetime.fromtimestamp(seconds, timezone.utc)
        if when > latest:
            continue
        name = user.rstrip(b'\0').decode('utf-8', 'replace')
        host_text = host.rstrip(b'\0').decode('utf-8', 'replace')
        source = _address(host_text)
        if source is None and any(address):
            raw = address[:4] if not any(address[4:]) else address
            try:
                source = str(ipaddress.ip_address(raw))
            except ValueError:
                source = None
        out.append(dict(kind='login', when=when.astimezone(),
                        user=_clean_user(name), source=source, method=None, key=None,
                        via='ssh' if source else line.rstrip(b'\0').decode('utf-8', 'replace')))
    return out


def _rotated_since(since):
    """Gaps for rotated copies of the system auth log changed after `since`: the logins they hold past the last
    check were rotated out before this one read the log."""
    out = []
    for log in LOGS:
        if not os.path.exists(log):
            continue
        for rotated in (f'{log}.1', f'{log}.1.gz', f'{log}.0'):
            try:
                changed = datetime.fromtimestamp(os.stat(rotated).st_mtime, timezone.utc)
            except OSError:
                continue
            if changed > since:
                out.append(f'{rotated} changed after the last check ({_iso(since)}): logins it holds since then '
                           'were not read; run megalodon logins check --log ' + rotated)
        break
    return out


def _from_log(log, gaps):
    form = SyslogWatch()
    out = events_from_lines(read_lines(str(log)), form=form)
    if gaps is not None and form.said():
        gaps.append(f'{log}: {form.said()}')
    return out


def read_events(logs=None, gaps=None):
    """Events from the given logs ('-' is standard input), else the system auth log, else wtmp. What could not
    be read is added to `gaps`."""
    if logs:
        out = []
        for log in logs:
            if os.path.basename(str(log)).startswith(('wtmp', 'btmp')):
                out += events_from_wtmp(log, gaps=gaps)
            else:
                out += _from_log(log, gaps)
        return sorted(out, key=lambda e: e['when'])
    for log in LOGS:
        if os.path.exists(log):
            return sorted(_from_log(log, gaps), key=lambda e: e['when'])
    if os.path.exists(WTMP):
        return sorted(events_from_wtmp(WTMP, gaps=gaps), key=lambda e: e['when'])
    raise LoginError('no auth log or wtmp found; pass --log, or pipe `journalctl -o short-iso` with --log -')


# ------------------------------------------------------------------ the baseline

def _write(path, value):
    path = Path(path).expanduser()
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    handle, temporary = tempfile.mkstemp(prefix='.logins-', dir=path.parent)
    try:
        os.fchmod(handle, 0o600)
        with os.fdopen(handle, 'w', encoding='utf-8') as stream:
            json.dump(value, stream, sort_keys=True, separators=(',', ':'))
        os.replace(temporary, path)
    except BaseException:
        if os.path.exists(temporary):
            os.unlink(temporary)
        raise


def _read(path, schema, what, hint=''):
    path = Path(path).expanduser()
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        raise LoginError(f'no {what} at {path}{hint}') from None
    except OSError as exc:
        raise LoginError(f'{what} {path} cannot be opened: {exc.strerror}') from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise LoginError(f'{what} {path} must be a mode-600 file owned by you')
        raw = os.read(fd, MAX_MANIFEST_BYTES + 1)
    finally:
        os.close(fd)
    try:
        value = json.loads(raw)
    except (ValueError, RecursionError):
        raise LoginError(f'{what} {path} is not valid JSON') from None
    if type(value) is not dict or value.get('schema') != schema:
        raise LoginError(f'{what} {path} has an unsupported format')
    return value


def _baseline(path, hint=''):
    """The login baseline, refused as such where a part the check or learn reads has the wrong type: one changed by
    hand or by someone else stops them with this message, not a traceback."""
    value = _read(path, SCHEMA, 'login baseline', hint)
    if any(type(value.get(key)) is not dict for key in ('users', 'sudo', 'su')) or \
            not all(_kept(entry) for entry in value['users'].values()) or \
            not all(_strings(targets) for key in ('sudo', 'su') for targets in value[key].values()):
        raise LoginError(f'login baseline {Path(path).expanduser()} has an unsupported format')
    return value


def _strings(value):
    return type(value) is list and all(type(item) is str for item in value)


def _kept(entry):
    """Whether one account's profile has the parts the check reads, each of its type."""
    return (type(entry) is dict and all(_strings(entry.get(key)) for key in ('networks', 'methods', 'keys'))
            and type(entry.get('hours')) is list and len(entry['hours']) == 24
            and all(type(count) is int for count in entry['hours'])
            and type(entry.get('logins')) is int and type(entry.get('remote', False)) is bool
            and _counts(entry.get('network_logins', {}))
            and type(entry.get('network_counts_partial', False)) is bool)


def _counts(value):
    return (type(value) is dict and len(value) <= MAX_PER_USER
            and all(type(k) is str and type(n) is int and n >= 1 for k, n in value.items()))


def _empty():
    return dict(schema=SCHEMA, users={}, sudo={}, su={})


def _add(items, value):
    if value is not None and value not in items and len(items) < MAX_PER_USER:
        items.append(value)
        items.sort()


def record(baseline, event):
    if event['kind'] == 'login':
        users = baseline['users']
        if event['user'] not in users and len(users) >= MAX_USERS:
            return
        entry = users.setdefault(event['user'], dict(networks=[], methods=[], keys=[], hours=[0] * 24, logins=0,
                                                     remote=False))
        if event.get('source') and _scope(event['source']) != 'local':
            network = _network(event['source'])
            if 'network_logins' not in entry and entry['networks']:
                # Learned before counts were kept: the counts start now and miss the logins before, so they never
                # stand for the whole history until the baseline is rebuilt.
                entry['network_counts_partial'] = True
            _add(entry['networks'], network)
            counts = entry.setdefault('network_logins', {})
            if network in counts or len(counts) < MAX_PER_USER:
                counts[network] = counts.get(network, 0) + 1
            entry['remote'] = True
        _add(entry['methods'], event.get('method'))
        _add(entry['keys'], event.get('key'))
        entry['hours'][event['when'].hour] += 1
        entry['logins'] += 1
    elif event['kind'] in ('sudo', 'su'):
        for target in event.get('targets') or [event['target']]:
            _add(baseline[event['kind']].setdefault(event['user'], []), target)


MAX_SEEN = 4096


def _mark(event):
    """A short digest of what an event says, which names it whichever log or place in a log it was read from."""
    text = json.dumps(event, sort_keys=True, default=str, separators=(',', ':'))
    return hashlib.sha256(text.encode('utf-8', 'surrogateescape')).hexdigest()[:16]


def _seen(events):
    """The events read at the time of the last one, by their digests. Logs often stamp whole seconds, so a line
    written later in the same second has the same time, and only what it says tells it from those already read:
    not its place, which changes when several logs are read together and one of them grows. More than MAX_SEEN
    events in that second give None: the whole second is then taken as read, as a cursor with no record is, so none of
    them is judged again (cutting the list would judge those left out again at every check)."""
    marks = sorted(_mark(event) for event in events if event['when'] == events[-1]['when'])
    return marks if len(marks) <= MAX_SEEN else None


def _cursor(events):
    return dict(schema=SCHEMA + '-cursor', last=_cursor_text(events[-1]['when']), seen=_seen(events))


def move_cursor(report, cursor=DEFAULT_CURSOR):
    """Take the logins of a `check(advance=False)` report as judged: the next check starts after them."""
    if report['last'] is not None:
        _write(cursor, dict(schema=SCHEMA + '-cursor', last=report['last'], seen=report['seen']))


def _after(events, since, seen):
    """The events after the cursor: those later than ``since``, and those at ``since`` not among ``seen`` (as many
    times as each was read: two identical lines in one second are two events). With no record (a cursor written
    before it was kept), every event at ``since`` is taken as read, as it was then."""
    fresh, left = [], Counter(seen or ())
    for event in events:
        if since is None or event['when'] > since:
            fresh.append(event)
        elif event['when'] == since and seen is not None:
            mark = _mark(event)
            if left[mark]:
                left[mark] -= 1
            else:
                fresh.append(event)
    return fresh


def _marks(value):
    """The digests a cursor kept, or None when it kept none or they are not digests."""
    if type(value) is list and len(value) <= MAX_SEEN and all(type(m) is str and len(m) == 16 for m in value):
        return value
    return None


def learn(manifest=DEFAULT_MANIFEST, *, logs=None, cursor=DEFAULT_CURSOR):
    path = Path(manifest).expanduser()
    baseline = _baseline(path) if path.exists() else _empty()
    events = read_events(logs)
    for event in events:
        record(baseline, event)
    baseline['recorded_at'] = _iso(_now())
    _write(path, baseline)
    if events and cursor:
        _write(cursor, _cursor(events))
    return dict(schema=REPORT_SCHEMA, action='learn', manifest=str(path), events=len(events),
                accounts=len(baseline['users']), sudo_users=len(baseline['sudo']))


def _uid_min(path='/etc/login.defs'):
    """The first UID of ordinary accounts, as useradd reads it from login.defs (1000 when it does not say).

    shadow's getdef keeps the last `UID_MIN` line; its value starts after the blanks and quotes that follow the
    name and ends at the next quote, and is read as strtoul reads it in base 0 (`0x7D0` and `03720` are 2000). A
    value strtoul does not read whole is a configuration error, and useradd uses 1000."""
    value = None
    try:
        for line in Path(path).read_text('utf-8', 'replace').split('\n'):
            fields = re.match(r'[ \t]*([^ \t]*)[ \t](.*)', line.rstrip(' \t\n\v\f\r'), re.S)
            if fields and fields[1] == 'UID_MIN':
                value = fields[2].lstrip(' \t"').split('"', 1)[0]
    except OSError:
        pass
    number = None if value is None else _strtoul(value)
    return 1000 if number is None else number


def _strtoul(text):
    """strtoul(text, &end, 0) when it reads all of `text` without overflow, else None."""
    match = re.fullmatch(r'[ \t\n\v\f\r]*([+-]?)(0[xX][0-9a-fA-F]+|0[0-7]*|[1-9][0-9]*)', text)
    if not match:
        return None
    number = int(match[2], 0) if not match[2].startswith('0') or match[2][1:2] in ('x', 'X') else int(match[2], 8)
    if number > 2**64 - 1:
        return None
    return (-number) % 2**64 if match[1] == '-' else number


def _no_login(shell):
    """Whether an account's shell is one that refuses a login (sshd still lets it in: a tunnel needs no shell)."""
    return os.path.basename(shell or '') in NO_LOGIN_SHELLS


def _account(user):
    try:
        entry = pwd.getpwnam(user)
    except KeyError:
        return None
    return entry


def _finding(rule, event, detail):
    severity, techniques, summary = RULES[rule]
    source = event.get('source')
    if rule == 'LOGIN_NEW_SOURCE' and source and _scope(source) == 'private':
        severity = 'MEDIUM'
    return dict(rule_id=rule, severity=severity, techniques=techniques, user=event['user'],
                src_ip=source, when=_iso(event['when']), detail=detail, summary=summary,
                evidence={k: v for k, v in dict(method=event.get('method'), key=event.get('key'), via=event.get('via'),
                                                target=event.get('target'), command=event.get('command'),
                                                targets=event['targets'] if len(event.get('targets') or ()) > 1
                                                else None, commands=event.get('commands')).items()
                          if v is not None})


def _clock(moment):
    """The time of day in hours, 0 <= h < 24, to the second."""
    return moment.hour + moment.minute / 60 + moment.second / 3600


def hour_support(hours, moment):
    """How many logins' worth of the baseline lie around `moment`'s time of day, on the clock face.

    Each count in `hours` is spread evenly over its hour, and each part is weighed by the von Mises kernel
    exp(kappa * (cos(angle) - 1)): 1 at the same minute, a quarter an hour away, under 1/200 two hours away. An hour with
    logins always gives its own minutes more than half a login's weight; an empty hour next to a busy one gives
    its edge minutes most of the neighbour's.
    """
    at = _clock(moment)
    total = 0.0
    for hour, count in enumerate(hours):
        if not count:
            continue
        weight = 0.0
        for step in range(_HOUR_STEPS):
            angle = 2 * math.pi * (hour + (step + 0.5) / _HOUR_STEPS - at) / 24
            weight += math.exp(HOUR_KAPPA * (math.cos(angle) - 1))
        total += count * weight / _HOUR_STEPS
    return total


def _nearest_hour(hours, moment):
    """The counted clock hour nearest `moment` around the clock face, or None when none is counted."""
    at = _clock(moment)
    counted = [hour for hour, count in enumerate(hours) if count]
    if not counted:
        return None
    return min(counted, key=lambda hour: (min((at - hour - 0.5) % 24, (hour + 0.5 - at) % 24), hour))


def new_network_chance(entry):
    """(Good-Turing chance of a never-used network, counted remote logins), or None while fewer than
    ROAMING_MIN_LOGINS are counted or the counts miss logins learned before counts were kept."""
    counts = entry.get('network_logins') or {}
    logins = sum(counts.values())
    if logins < ROAMING_MIN_LOGINS or entry.get('network_counts_partial') or any(network not in counts for network in entry['networks']):
        return None
    return sum(1 for n in counts.values() if n == 1) / logins, logins


def judge(baseline, event):
    """Findings for one event against the baseline (the event is then learned, so it is reported once)."""
    found, user = [], event['user']
    if event['kind'] == 'login':
        source = event.get('source')
        account = _account(user)
        if account is not None and user != 'root' and (account.pw_uid < _uid_min()
                                                      or _no_login(account.pw_shell)):
            found.append(_finding('LOGIN_SERVICE_ACCOUNT', event,
                                  f'{user} (UID {account.pw_uid}, shell {account.pw_shell}) logged in'
                                  + (f' from {source}' if source else '')))
        entry = baseline['users'].get(user)
        remote = bool(source) and _scope(source) != 'local'
        if entry is None:
            if user == 'root' and remote:
                found.append(_finding('LOGIN_ROOT_REMOTE', event, f'root logged in from {source}'))
            elif not found:
                found.append(_finding('LOGIN_NEW_ACCOUNT', event, f'{user} logged in for the first time'
                                      + (f' from {source}' if source else '')))
            return found
        if remote and user == 'root' and not entry.get('remote'):
            found.append(_finding('LOGIN_ROOT_REMOTE', event, f'root logged in from {source}'))
        elif remote and _network(source) not in entry['networks']:
            finding = _finding('LOGIN_NEW_SOURCE', event, f'{user} logged in from {source}, a network it has '
                                                          'never used')
            roaming = new_network_chance(entry)
            if roaming is not None:
                chance, logins = roaming
                finding['evidence'].update(remote_logins=logins, new_network_chance=round(chance, 4))
                if chance >= ROAMING_MASS and finding['severity'] == 'HIGH':
                    finding['severity'] = 'MEDIUM'
                    finding['detail'] += f'; it often logs in from new networks ({chance:.0%} of {logins} logins)'
            found.append(finding)
        if event.get('key') and event['key'] not in entry['keys']:
            found.append(_finding('LOGIN_NEW_KEY', event, f'{user} logged in with a new SSH key {event["key"]}'))
        elif event.get('method') and entry['methods'] and event['method'] not in entry['methods']:
            found.append(_finding('LOGIN_NEW_METHOD', event, f'{user} logged in by {event["method"]}; it always used '
                                                             f'{", ".join(entry["methods"])}'))
        if (entry['logins'] >= MIN_LOGINS_FOR_HOURS and entry['hours'][event['when'].hour] == 0
                and hour_support(entry['hours'], event['when']) < HOUR_SUPPORT):
            nearest = _nearest_hour(entry['hours'], event['when'])
            found.append(_finding('LOGIN_UNUSUAL_HOUR', event,
                                  f'{user} logged in at {event["when"]:%H:%M}, an hour it never logs in'
                                  + (f'; its nearest usual hour is {nearest:02d}:00-{nearest:02d}:59'
                                     if nearest is not None else '')))
    elif event['kind'] == 'sudo':
        # A line whose folder or command holds a USER= field can be read as more than one user: each is weighed.
        targets = baseline['sudo'].get(user)
        named = event.get('targets') or [event['target']]
        if targets is None:
            found.append(_finding('SUDO_FIRST_USE', event, f'{user} used sudo for the first time, as '
                                                           f'{" or ".join(named)}: {event["command"]}'))
        elif any(target not in targets for target in named):
            new = [target for target in named if target not in targets]
            found.append(_finding('SUDO_NEW_TARGET', event, f'{user} used sudo as {" or ".join(new)} for the first '
                                                            'time'))
    elif event['kind'] == 'su':
        if event['target'] not in baseline['su'].get(user, []):
            found.append(_finding('SU_NEW', event, f'{user} switched to {event["target"]} with su for the first time'))
    return found


def check(manifest=DEFAULT_MANIFEST, *, logs=None, cursor=DEFAULT_CURSOR, every=False, after=None, seen=None,
          advance=True):
    """Findings for events after the cursor (all with every=True); the cursor then moves to the last event.

    A caller that keeps its own cursor passes it as `after` and `seen` with no cursor file, and keeps the report's
    `last` and `seen`. One that must first tell someone what was found passes advance=False, and moves the cursor with
    `move_cursor` once it has.
    """
    baseline = _baseline(manifest, '; run megalodon logins learn')
    gaps = []
    events = read_events(logs, gaps)
    since = None
    if after is not None and not every:
        since, seen = _cursor_time(after), _marks(seen)
    elif cursor and not every and Path(cursor).expanduser().exists():
        kept = _read(cursor, SCHEMA + '-cursor', 'login cursor')
        since, seen = _cursor_time(kept.get('last')), _marks(kept.get('seen'))
    if since is not None:
        # Records past the last 200,000 of wtmp matter only when the oldest one read is newer than the last check.
        if events and events[0]['when'] <= since:
            gaps = [g for g in gaps if not g.endswith(WTMP_UNREAD)]
        if not logs:
            gaps += _rotated_since(since)
    fresh = _after(events, since, seen)
    findings = []
    for event in fresh:
        findings += judge(baseline, event)
        # Judged once: a second login from the same new network in this run is not reported again.
        record(baseline, event)
    if events and cursor and advance:
        _write(cursor, _cursor(events))
    findings.sort(key=lambda f: (RANK.index(f['severity']), f['when']))
    return dict(schema=REPORT_SCHEMA, action='check', manifest=str(Path(manifest).expanduser()), checked_at=_iso(_now()),
                events=len(fresh), findings=findings, gaps=gaps, last=_cursor_text(events[-1]['when']) if events else after,
                seen=_seen(events) if events else _marks(seen),
                note='Logins you recognize can be added with `megalodon logins learn` over the same log.')
