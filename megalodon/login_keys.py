"""Which SSH keys can sign in to this machine, as whom, with what limits, and when each was last used.

A key somebody added years ago opens the door as well today as it did then. The
start-up watch says when a key file changes, and the login watch says when a key
is new to an account. This one lists what is there: every key line sshd reads
for every account, and the last sign-in with it in the logs.

Raised are a key that opens root directly, one key that opens several accounts,
and a private key kept here with no passphrase. Most keys are meant to be there.

A key with no sign-in in the logs is "not seen used since DATE", where DATE is
how far back the logs go without a break. It is never called unused. With no log
that can be read, its last use is not known.

Nothing is changed and no key is tried. What a private key file holds is never
kept or printed: only where it is, and whether it has a passphrase.
"""
from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
import functools
import glob
import gzip
import hashlib
import json
import os
import posixpath
import re
import stat
import zlib

from . import exposed_secrets, hardening_review, login_watch
from . import persistence_watch as startup
from .auth_review import FORMATS, MAX_INPUT_BYTES, SyslogWatch, ValidationError, _Clock, read_lines, syslog_line
from .root_access import AccessError, intended, keep_intended

SCHEMA = 'megalodon-login-keys-v1'
INTENDED_SCHEMA = 'megalodon-login-keys-intended-v1'
DEFAULT_INTENDED = '~/.config/megalodon/login-keys.json'
MAX_FILE = 1 << 20
MAX_ACCOUNTS = 2000
MAX_COMMANDS = 50           # commands looked at for a secret in one forced command
MAX_KEYS = 2000
MAX_KEY_FILES = 200                   # private key files looked at in one home
MAX_COPIES = 60                       # older copies of one log
SHORT_LOGS = timedelta(days=30)       # with less than this behind it, "not seen used" says little
NO_LOGIN = frozenset(login_watch.NO_LOGIN_SHELLS)
QUIET = frozenset({'quiet', 'fatal', 'error'})        # sshd's LogLevel values that leave out accepted sign-ins
EVERYWHERE = frozenset({'*', '0.0.0.0/0', '::/0', '*.*.*.*'})
# What sshd(8) lists under "AUTHORIZED_KEYS FILE FORMAT". A line with any other option is one sshd passes over.
FLAGS = frozenset({'cert-authority', 'restrict', 'no-touch-required', 'verify-required'} | {
    prefix + name for prefix in ('', 'no-') for name in ('agent-forwarding', 'port-forwarding', 'pty', 'user-rc',
                                                         'x11-forwarding')})
VALUED = frozenset({'command', 'environment', 'expiry-time', 'from', 'permitlisten', 'permitopen', 'principals', 'tunnel'})
ONCE = ('command', 'from', 'principals')          # given twice, sshd refuses the line
OPTION = re.compile(r'([A-Za-z0-9-]+)(?:="((?:\\"|[^"])*)")?')
WHO_LIMITS = ('allowusers', 'denyusers', 'allowgroups', 'denygroups')
# Programs whose own options can hold a password, wherever they are in a forced command, and a variable that holds one.
SECRET_PROGRAMS = exposed_secrets.PASSWORD_ATTACHED | {'curl', 'wget', 'sshpass'}
SECRET_NAME = re.compile(r'(\w*(?:PASSW|PASSPHRASE|_PASS|TOKEN|SECRET|API_?KEY)\w*)=.', re.IGNORECASE | re.ASCII)
PUTTY = re.compile(r'\APuTTY-User-Key-File-\d+: (\S+)\r?\nEncryption: (\S+)\r?$', re.MULTILINE)
PUTTY_PUBLIC = re.compile(r'^Public-Lines: \d+\r?\n((?:[A-Za-z0-9+/=]+\r?\n)+)', re.MULTILINE)
_RANK = ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')

RULES = {
    'KEY_OPENS_ROOT': ('MEDIUM', ('T1098.004', 'T1021.004'),
                       'An SSH key signs in as root directly, so whoever holds it has the whole machine.'),
    'KEY_OPENS_SEVERAL': ('MEDIUM', ('T1098.004', 'T1021.004'),
                          'One SSH key opens several accounts: losing it loses them all, and the log of one says little '
                          'about who it was.'),
    'PRIVATE_KEY_NO_PASSPHRASE': ('MEDIUM', ('T1552.004',),
                                  'A private key here has no passphrase: whoever copies the file can use it at once.'),
}
FIXES = {
    'KEY_OPENS_ROOT': 'Sign in as your own account and use sudo there. Then take the line out of the file, or limit it '
                      'with from= and command= if a program needs it.',
    'KEY_OPENS_SEVERAL': 'Give each account, or each person, a key of its own, and take the shared line out where it is '
                         'not needed.',
    'PRIVATE_KEY_NO_PASSPHRASE': 'Give it a passphrase with `ssh-keygen -p -f FILE`. If a program uses it with nobody '
                                 'there, limit the key where it signs in, with from= and command=.',
}


class KeysError(ValueError):
    pass


def _iso(moment):
    return moment.astimezone(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


# ------------------------------------------------------------------ one key line

def _options(text):
    """{name: [values]} of a key line's options as sshd splits them, or None where it would refuse the line."""
    found, at = {}, 0
    while at < len(text):
        match = OPTION.match(text, at)
        if not match:
            return None
        name, value = match[1].lower(), match[2]
        if name not in (FLAGS if value is None else VALUED):
            return None
        found.setdefault(name, []).append(value if value is None else value.replace('\\"', '"'))
        at = match.end()
        if at < len(text):
            if text[at] != ',':
                return None
            at += 1                     # a comma at the end is fine by sshd
    if any(len(found.get(name, ())) > 1 for name in ONCE) or ('principals' in found and 'cert-authority' not in found):
        return None
    return found


def _expiry(value):
    """When an expiry-time ends, or None for one sshd cannot read: YYYYMMDD[HHMM[SS]], local time unless it ends in Z."""
    digits = value[:-1] if value[-1:] in ('Z', 'z') else value
    form = {8: '%Y%m%d', 12: '%Y%m%d%H%M', 14: '%Y%m%d%H%M%S'}.get(len(digits))
    if form is None or not digits.isdigit():
        return None
    try:
        moment = datetime.strptime(digits, form)
        return moment.replace(tzinfo=timezone.utc) if digits != value else moment.astimezone()
    except (ValueError, OverflowError, OSError):
        return None


def _without_secrets(text):
    """(the words of a command with each password and token left out, whether there was one)."""
    words = [word for part in re.split('[\\s\'"`]+', text) if (word := part.strip(';|&()'))]
    starts = [at for at, word in enumerate(words) if at == 0 or os.path.basename(word) in SECRET_PROGRAMS]
    blanks, shown = {}, list(words)
    for start in starts[:MAX_COMMANDS]:
        for *_, where in exposed_secrets.command_line_findings(words[start:start + 400 if start else None]):
            if where:
                blanks.setdefault(start + where[0], set()).add(where[1:])
    for at, spans in blanks.items():
        for begin, end in sorted(spans, reverse=True):
            shown[at] = f'{shown[at][:begin]}(secret){shown[at][end:]}'
    for at, found in enumerate(shown):
        match = SECRET_NAME.match(found)
        word = f'{match[1]}=(secret)' if match else found
        word = functools.reduce(lambda said, token: token[1].sub('(secret)', said), exposed_secrets.TOKENS, word)
        shown[at] = exposed_secrets.URL_PASSWORD.sub(
            lambda m: m[0][:m.start(1) - m.start()] + '(secret)' + m[0][m.end(1) - m.start():], word)
    return shown, shown != words or bool(exposed_secrets.secrets_in(text))


def _command(text):
    """A forced command as it is listed: in full, or its program only where it holds a password or token."""
    text = text.strip()
    words, secret = _without_secrets(text)
    if secret:
        program = next((word for word in words if '=' not in word and '(secret)' not in word), 'a command')
        return f'{program[:80]} (the rest holds a secret and is not shown)'
    return text if len(text) <= 160 else text[:157] + '...'


def _every_option(options):
    """All of a line's options, for a mark to notice any change: what the list cuts short or does not show too, but
    never a password or token, since a mark is kept and could be used to guess it."""
    return sorted([name, [value if value is None else _without_secrets(value)[0] for value in values]]
                  for name, values in (options or {}).items())


def _limits(options, now):
    """(what the options limit, for the list; why sshd would not take the key now, or None)."""
    if options is None:
        return {}, 'sshd does not take a line with these options'
    limits, why = {}, None
    hosts = [part.strip() for value in options.get('from', ()) for part in value.split(',')]
    if options.get('from') and not EVERYWHERE & set(hosts):
        limits['from'] = ','.join(hosts)[:300]
    if options.get('command'):
        limits['command'] = _command(options['command'][0])
    times = [_expiry(value) for value in options.get('expiry-time', ())]
    if None in times:
        why = 'sshd cannot read its expiry-time, so it does not take the line'
    elif times:
        limits['expires'] = _iso(min(times))
        if min(times) <= now:
            why = f'it expired on {_iso(min(times))[:10]}'
    if 'restrict' in options:
        limits['restrict'] = True
    return limits, why


def _key_lines(text):
    """(line number, type, fingerprint, name, options or None where sshd refuses them) for each key line, as sshd
    reads it: a key, or else options and then a key."""
    for number, raw in enumerate(text.split('\n'), 1):
        line = raw.split('\0', 1)[0].lstrip(' \t')
        if not line.strip() or line.lstrip().startswith('#'):
            continue
        found, options = startup._ssh_key(line), {}
        if not found:
            rest = startup._past_options(line)
            found, options = startup._ssh_key(rest), _options(line[:len(line) - len(rest)])
        if found:
            kind, blob, name = found
            yield number, kind, _fingerprint(blob), name[:80], options


def _fingerprint(blob):
    return 'SHA256:' + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip('=')


# ------------------------------------------------------------------ files

def _read(path):
    """A regular file's text, never through a link at its end; None if there is none. Raises OSError."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except (FileNotFoundError, NotADirectoryError):
        return None
    with os.fdopen(fd, 'rb') as stream:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        data = stream.read(MAX_FILE + 1)
    if len(data) > MAX_FILE:
        raise OSError(27, 'it is larger than 1 MiB')
    return data.decode('utf-8', 'replace')


def _in_a_condition(root):
    """Why sshd may leave a sign-in with a key out of the log for some connections, or None. A Match block can set this
    for one account only, so every settings file is looked through, whatever block a line is in."""
    unread = 'part of sshd\'s settings could not be read, and it may leave sign-ins out of the log'
    waiting, seen = ['etc/ssh/sshd_config'], set()
    while waiting:
        path = waiting.pop()
        if path in seen:
            continue
        seen.add(path)
        try:
            text, cut = hardening_review._read(os.path.join(root, path))
        except (OSError, ValueError):
            return unread
        if cut or len(seen) > hardening_review.MAX_SSH_INCLUDES:
            return unread
        for word, values in filter(None, map(hardening_review._sshd_line, hardening_review._sshd_lines(text))):
            value = ' '.join(values or ()).lower()
            if word == 'authenticationmethods' and ',' in value:
                return 'sshd asks some sign-ins for more than one step (AuthenticationMethods), and logs only the last one'
            if (word == 'loglevel' and value in QUIET) or (word == 'syslogfacility' and value not in ('auth', 'authpriv')):
                return 'sshd leaves some sign-ins out of the sign-in log (LogLevel or SyslogFacility in a Match block)'
            for each in values or () if word == 'include' else ():
                pattern = posixpath.normpath(posixpath.join('/etc/ssh', hardening_review._sshd_glob(each)))
                if not pattern.startswith('/etc/ssh/'):
                    return unread
                waiting += [os.path.relpath(found, root) for found in glob.glob(
                    os.path.join(glob.escape(root), pattern.lstrip('/')))]
    return None


def _sshd(root, gaps, limits):
    """What sshd's settings say about keys: dict(here, closed(account, limits) -> why or None, logs -> why not)."""
    def setting(name):
        return settings.get(name, (None, True))[0]
    settings, others = {}, startup._sshd_configs(root)[1:]
    here = os.path.lexists(os.path.join(root, 'etc/ssh/sshd_config')) or bool(others)
    if here:
        try:
            settings, notes, complete = hardening_review._ssh_settings(root)
        except (OSError, ValueError) as exc:
            notes, complete = [f'its settings cannot be read ({exc})'], False
        (limits if complete else gaps).extend(f'sshd: {note}' for note in notes)
    else:
        notes, complete = [], True
        limits.append('no SSH server is set up here, so no key is counted as opening an account. Another server, such as '
                    'dropbear, is not covered')
    if others:
        limits.append(f'sshd is also started with {", ".join(others)}: which keys that one turns away is not judged, so a key '
                      'may be listed as open although no sshd takes it')
    used = [word for word in WHO_LIMITS if setting(word)]
    if used:
        names = dict(zip(WHO_LIMITS, ('AllowUsers', 'DenyUsers', 'AllowGroups', 'DenyGroups'), strict=True))
        limits.append(f'sshd lets only some accounts in ({", ".join(names[w] for w in used)}): that is not applied here, so '
                    'a key may be listed for an account it cannot open')
    # A Match block can set each of these again, and so can another sshd's own settings file, so "no" closes a key only
    # where there is neither.
    sure = complete and not notes and not others

    def closed(uid, limits):
        if not here:
            return 'no SSH server is set up here'
        if not sure:
            return None
        if setting('pubkeyauthentication') == 'no':
            return 'sshd takes no keys (PubkeyAuthentication no)'
        as_root = setting('permitrootlogin')
        if uid == 0 and as_root == 'no':
            return 'sshd lets nobody in as root (PermitRootLogin no)'
        if uid == 0 and as_root == 'forced-commands-only' and 'command' not in limits:
            return 'sshd lets root in only with a fixed command (PermitRootLogin forced-commands-only)'
        return None

    silent = None
    if setting('loglevel') in QUIET:
        silent = f'sshd is set to LogLevel {setting("loglevel").upper()}, which leaves sign-ins out of the log'
    elif setting('syslogfacility') not in (None, 'auth', 'authpriv'):
        silent = f'sshd logs to {setting("syslogfacility").upper()}, not to the sign-in log'
    elif ',' in (setting('authenticationmethods') or ''):
        silent = 'sshd asks for more than one step (AuthenticationMethods), and logs only the last one'
    elif others:
        silent = f'sshd is also started with {", ".join(others)}, and whether that one logs every sign-in is not judged'
    elif here:
        silent = _in_a_condition(root)
    return dict(closed=closed, silent=silent)


def _key_programs(root):
    """The programs sshd also gets keys from, whose keys are not listed: no key listed is then not no key."""
    return [words[0] for words in startup._sshd_settings(root)[0]['AuthorizedKeysCommand'] if words[0].lower() != 'none']


def _places(root, people, gaps, limits):
    """(account, uid, the file as sshd names it, the file here) for each key file sshd reads for each account."""
    settings, unreadable = startup._sshd_settings(root)
    for path in unreadable:
        gaps.append(f'{path} cannot be read, so key files it names are not known; run as root')
    for words in settings['AuthorizedKeysCommand']:
        if words[0].lower() != 'none':
            limits.append(f'sshd also gets keys from a program, {words[0]}: those keys are not listed')
    seen = set()
    for words in settings['AuthorizedKeysFile']:
        for _, template in startup._key_file_templates(words, people):
            for name, account in people.items():
                path = startup._key_file_path(template, name, account['uid'], account['home'])
                if (name, path) not in seen:
                    seen.add((name, path))
                    yield name, account['uid'], path, startup._expand(path, root, '')
    for words in settings['TrustedUserCAKeys']:
        for _, (path,) in startup._key_file_templates(words, people, 'path'):
            yield None, None, path, startup._expand(path, root, '')


def _keys(root, people, sshd, now, gaps, beyond):
    """Every key line, with the account it is for. An account of None is a signing key: what it signs can open any."""
    found, denied = [], []
    for name, uid, shown, path in _places(root, people, gaps, beyond):
        try:
            text = _read(path)
        except OSError as exc:
            denied.append(shown) if isinstance(exc, PermissionError) else gaps.append(
                f'{shown} cannot be read ({exc.strerror}), so the keys in it are not known')
            continue
        for number, kind, fingerprint, title, options in _key_lines(text or ''):
            if len(found) >= MAX_KEYS:
                gaps.append(f'only the first {MAX_KEYS} keys are listed')
                return found
            limits, why = _limits(options, now)
            row = dict(account=name or 'any', uid=uid, name=title, type=kind, fingerprint=fingerprint, file=shown,
                       line=number, limits=limits, signs_others=name is None or 'cert-authority' in (options or {}))
            row['options'] = _every_option(options)     # for the mark only: `check` takes it out
            why = why or sshd['closed'](uid, limits)
            row.update(opens=why is None, **({'why_not': why} if why else {}))
            if name and posixpath.basename(people[name]['shell'] or '/bin/sh') in NO_LOGIN:
                row['no_shell'] = True          # it opens no shell, though sshd may still pass traffic through
            found.append(row)
    if denied:
        gaps.append(f'{len(denied)} key files cannot be read, such as {denied[0]}: run as root to list every account')
    return found


# ------------------------------------------------------------------ when each was last used

def _log_lines(path, root):
    machine = os.path.join(root, path.lstrip('/'))
    if not path.endswith('.gz'):
        yield from read_lines(machine)
        return
    fd = os.open(machine, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, 'rb') as raw, gzip.GzipFile(fileobj=raw) as stream:
        total = 0
        while line := stream.readline(1 << 20):
            total += len(line)
            if total > MAX_INPUT_BYTES:
                raise ValidationError('it is larger than 64 MiB')
            yield line


def _copies(root, limits):
    """The sign-in log and its older copies, newest first, up to the first one that is missing."""
    log = next((each for each in login_watch.LOGS if os.path.exists(os.path.join(root, each.lstrip('/')))), None)
    if log is None:
        return []
    here = os.path.join(root, log.lstrip('/'))
    numbered, dated = {}, []
    for path in glob.glob(glob.escape(here) + '[.-]*'):
        rest = path[len(here):]
        if match := re.fullmatch(r'\.(\d{1,4})(?:\.gz)?', rest):
            numbered[int(match[1])] = log + rest
        elif re.fullmatch(r'-\d{8}(?:\.gz)?', rest):
            dated.append(log + rest)
    found, number = [log], 0 if 0 in numbered else 1
    while number in numbered:
        found.append(numbered.pop(number))
        number += 1
    if numbered:
        limits.append(f'{log}.{number} is missing, so older copies of the log are not counted')
    return [*found, *sorted(dated, reverse=True)][:MAX_COPIES]


def _usage(root, now, gaps, limits):
    """({(account, fingerprint): last sign-in}, the accounts with a sign-in whose key the log does not name as SHA256,
    how far back the logs go without a break, or None)."""
    used, unnamed, back = {}, set(), None
    clock = _Clock(now.astimezone())
    for path in _copies(root, limits):
        form, first = SyslogWatch(), None

        def lines(path=path):
            nonlocal first
            for raw in _log_lines(path, root):
                if first is None:
                    read = syslog_line(raw.decode('utf-8', 'replace').rstrip('\r\n'), clock)
                    first = read[0] if read else None
                yield raw
        broken = None
        try:
            events = login_watch.events_from_lines(lines(), reference=now, form=form)
        except (OSError, ValidationError, EOFError, zlib.error) as exc:
            broken, events = getattr(exc, 'strerror', None) or str(exc), []
        for event in events:
            if event['kind'] == 'login' and event.get('key'):
                who = event['user'], event['key']
                used[who] = max(used.get(who, event['when']), event['when'])
            elif event['kind'] == 'login' and event['method'] == 'publickey':
                unnamed.add(event['user'])
        broken = broken or form.unread(FORMATS)
        if broken:
            gaps.append(f'{path} could not be read in full ({broken}), so what it and older copies hold is not counted')
            break
        if first is not None:
            back = min(back or first, first)
    return used, unnamed, back


def _last_used(root, keys, sshd, now, gaps, limits):
    used, unnamed, back = _usage(root, now, gaps, limits)
    if sshd['silent']:
        back = None
        limits.append(f'{sshd["silent"]}, so when a key was last used is not known')
    elif back is None:
        limits.append('no sign-in log could be read from a known time on, so when a key was last used is not known. Logs kept '
                    'only in the journal are not read')
    elif now - back < SHORT_LOGS:
        limits.append(f'the sign-in logs go only back to {_iso(back)[:10]}: a key used less often than that looks the same as '
                    'one nobody uses')
    if unnamed := sorted(unnamed & {key['account'] for key in keys}):
        limits.append(f'the log has sign-ins for {", ".join(unnamed[:10])} where it does not name the key by its SHA256 '
                      'fingerprint (FingerprintHash md5, or an old sshd), so their keys may have been used later than shown')
    for key in keys:
        last = used.get((key['account'], key['fingerprint']))
        key['last_used'] = _iso(last) if last else None
        key['not_seen_since'] = _iso(back)[:10] if back and not last and not key['signs_others'] \
            and key['account'] not in unnamed else None
    return _iso(back) if back else None


def use(key):
    """What is known of a key's last use, in words."""
    if key['last_used']:
        return f'last used {key["last_used"][:10]}'
    return f'not seen used since {key["not_seen_since"]}' if key['not_seen_since'] else 'last use not known'


# ------------------------------------------------------------------ private keys kept here

def _public_half(body):
    """(whether it has a passphrase, type, fingerprint) of an OpenSSH private key, from the part before the secret one;
    None where it is cut off or in another form."""
    try:
        data = base64.b64decode(''.join(body.split()), validate=True)
        if not data.startswith(b'openssh-key-v1\0'):
            return None
        at, parts = 15, []
        for _ in range(3):
            size = int.from_bytes(data[at:at + 4], 'big')
            parts.append(data[at + 4:at + 4 + size])
            at += 4 + size
        size = int.from_bytes(data[at + 4:at + 8], 'big')
        public = data[at + 8:at + 8 + size]
        kind = public[4:4 + int.from_bytes(public[:4], 'big')].decode('ascii')
        if at > len(data) or len(public) != size or not kind or len(data) <= at + 12 + size:
            return None
    except (ValueError, IndexError):
        return None
    return parts[0] != b'none', kind, _fingerprint(public)


def _other_half(body, beside):
    """The fingerprint of the public key in `beside`, the text of the .pub file next to a key, where the private key
    holds that same public key; None where it does not, or does not say. The file beside it may be an old one."""
    try:
        blob = next(key[1] for line in beside.split('\n') if (key := startup._ssh_key(line)))
        data = base64.b64decode(''.join(body.split()), validate=True)
    except (StopIteration, ValueError):
        return None
    at, last = 0, b''
    while at + 4 <= len(blob):                  # the last part is the key's own number, after its kind and its curve
        size = int.from_bytes(blob[at:at + 4], 'big')
        last, at = blob[at + 4:at + 4 + size], at + 4 + size
    return _fingerprint(blob) if at == len(blob) and len(last) >= 32 and last in data else None


def _private_key(text, beside=''):
    """dict(passphrase: True, False or None for not known, type, fingerprint) of a private key file, None if it is not
    one. Nothing of the key itself is in it. `beside` is the text of the .pub file next to it."""
    if match := PUTTY.search(text):
        half = PUTTY_PUBLIC.search(text)
        try:
            half = half and base64.b64decode(''.join(half[1].split()), validate=True)
        except ValueError:
            half = None
        return dict(passphrase=match[2] != 'none', type=match[1], fingerprint=_fingerprint(half) if half else None)
    match = exposed_secrets.PRIVATE_KEY.search(text)
    if not match:
        return dict(passphrase=None, type=None, fingerprint=None) if '-----BEGIN' in text and 'PRIVATE KEY-----' in text \
            and 'PGP' not in text else None
    label, body = match[1], match[2]
    if label.startswith('PGP'):
        return None
    if label.startswith('OPENSSH'):
        read = _public_half(body)
        return dict(zip(('passphrase', 'type', 'fingerprint'), read or (None, None, None), strict=True))
    if not exposed_secrets._key_body(body):
        return dict(passphrase=None, type=None, fingerprint=None)
    return dict(passphrase='ENCRYPTED' in label or 'Proc-Type: 4,ENCRYPTED' in body, type=label.split()[0],
                fingerprint=_other_half(body, beside))


def _private(root, people, gaps):
    """The private keys in each account's ~/.ssh: [dict(file, owner, passphrase, type, fingerprint)]."""
    found, seen = [], set()
    for name, account in people.items():
        shown = posixpath.join(account['home'] or '/', '.ssh')
        folder = startup._expand(shown, root, '')
        if folder in seen:
            continue
        seen.add(folder)
        try:
            names = sorted(os.listdir(folder))
        except (FileNotFoundError, NotADirectoryError):
            continue
        except OSError:
            gaps.append(f'{shown} cannot be read, so private keys in it are not known; run as root')
            continue
        if len(names) > MAX_KEY_FILES:
            gaps.append(f'only the first {MAX_KEY_FILES} files in {shown} were looked at for private keys')
        for each in names[:MAX_KEY_FILES]:
            if each.endswith('.pub') or each.startswith(('known_hosts', 'authorized_keys')):
                continue
            place = posixpath.join(shown, each)
            try:
                text = _read(os.path.join(folder, each))
            except OSError as exc:
                gaps.append(f'{place} cannot be read ({exc.strerror}), so whether it is a key is not known')
                continue
            try:
                beside = text and _read(os.path.join(folder, each + '.pub'))
            except OSError:
                beside = None
            key = _private_key(text, beside or '') if text else None
            if key is None:
                continue
            if key['passphrase'] is None:
                gaps.append(f'{place} looks like a private key, but whether it has a passphrase cannot be told')
            found.append(dict(file=place, owner=name, **key))
    return found


# ------------------------------------------------------------------ the check

def _finding(rule, ident, detail, kept, mark, severity=None, **extra):
    usual, techniques, summary = RULES[rule]
    changed = ' You marked this as intended, and it has changed since.' if ident in kept else ''
    return dict(rule_id=rule, severity=severity or usual, techniques=list(techniques), summary=summary,
                detail=detail + changed, subject=ident, allow_as=ident, fix=FIXES[rule], mark=mark, **extra)


def _named(key):
    return f'{key["fingerprint"]} ({key["name"]})' if key['name'] else key['fingerprint']


def _mark(*parts):
    return hashlib.sha256(json.dumps(parts).encode('utf-8', 'surrogatepass')).hexdigest()[:32]


def _limit_words(limits):
    words = [f'from {limits["from"]}' if 'from' in limits else '', f'only to run `{limits["command"]}`'
             if 'command' in limits else '', f'until {limits["expires"][:10]}' if 'expires' in limits else '']
    return ', '.join(filter(None, words)) or 'with no limit'


def _judge(keys, private, kept):
    found, working = [], [key for key in keys if key['opens'] and key['account'] != 'any']
    groups = {}
    for key in working:
        groups.setdefault(key['fingerprint'], []).append(key)
    for fingerprint, rows in groups.items():
        as_root = [row for row in rows if row['uid'] == 0]
        if as_root:
            where = '; '.join(f'{row["file"]} line {row["line"]}, {_limit_words(row["limits"])}' for row in as_root[:5])
            limited = all({'from', 'command'} & set(row['limits']) for row in as_root)
            found.append(_finding(
                'KEY_OPENS_ROOT', f'root:{fingerprint}', f'The key {_named(as_root[0])} signs in as root: {where}', kept,
                _mark(sorted([row['file'], row['options']] for row in as_root)),
                'LOW' if limited else None, place=as_root[0]['file']))
        uids = {row['uid']: row['account'] for row in rows}
        if len(uids) > 1:
            names = sorted({row['account'] for row in rows})
            listed = ', '.join(names[:10]) + (f' and {len(names) - 10} more' if len(names) > 10 else '')
            found.append(_finding('KEY_OPENS_SEVERAL', f'several:{fingerprint}',
                                  f'The key {_named(rows[0])} opens {len(uids)} accounts: {listed}', kept,
                                  _mark(sorted([row['account'], row['file'], row['options']] for row in rows)),
                                  place=rows[0]['file']))
    for key in private:
        if key['passphrase'] is not False or (key['type'] or '').startswith('sk-'):
            continue                            # a key kept in a security key needs that key in hand
        opens = sorted({row['account'] for row in groups.get(key['fingerprint'], ())})
        beyond = [name for name in opens if name != key['owner']]
        also = f'. It opens {", ".join(opens[:10])} on this computer' if opens else '' if key['fingerprint'] else \
            '. Its file does not say which key it is, so which accounts it opens is not known'
        found.append(_finding('PRIVATE_KEY_NO_PASSPHRASE', f'private:{key["file"]}',
                              f'The private key {key["file"]} of {key["owner"]} has no passphrase{also}', kept,
                              _mark(key['fingerprint'], beyond), 'HIGH' if beyond else None, place=key['file']))
    return found


def look(root='/', *, now=None):
    """(keys, private keys, findings before any are marked, how far the logs go back, accounts, gaps, limits).

    `gaps` is what could not be read this time. `limits` is what this check does not know on this computer however often
    it runs, such as what came before the oldest log: kept apart, so that it does not make every run an incomplete one."""
    now = now or datetime.now(timezone.utc)
    people, gaps, limits = startup._accounts(root), [], []
    if people is None:
        raise KeysError('/etc/passwd cannot be read, so which accounts there are is not known')
    if len(people) > MAX_ACCOUNTS:
        gaps.append(f'only the first {MAX_ACCOUNTS} accounts were looked at')
        people = dict(list(people.items())[:MAX_ACCOUNTS])
    sshd = _sshd(root, gaps, limits)
    keys = _keys(root, people, sshd, now, gaps, limits)
    back = _last_used(root, keys, sshd, now, gaps, limits) if keys else None
    private = _private(root, people, gaps)
    keys.sort(key=lambda key: (key['uid'] != 0, key['account'], key['file'], key['line']))
    return keys, private, back, people, list(dict.fromkeys(gaps)), list(dict.fromkeys(limits))


def check(root='/', *, now=None, intended_file=None):
    """Every key that can sign in here, and the ones to look at first. Nothing is changed."""
    keys, private, back, people, gaps, limits = look(root, now=now)
    try:
        kept = intended(intended_file or DEFAULT_INTENDED, schema=INTENDED_SCHEMA)
    except AccessError as exc:
        kept = {}
        gaps.append(str(exc))
    findings = [f for f in _judge(keys, private, kept) if kept.get(f['subject']) != f['mark']]
    for finding in findings:
        del finding['mark']
    for key in keys:
        del key['options']
    findings.sort(key=lambda f: (_RANK.index(f['severity']), f['rule_id'], f['subject']))
    return dict(schema=SCHEMA, action='check', checked_at=_iso(now or datetime.now(timezone.utc)), findings=findings,
                keys=keys, key_programs=_key_programs(root), private_keys=private, logs_go_back_to=back, accounts=len(people), gaps=gaps,
                coverage_scope=limits, action_authority='none',
                note='A key that is listed is not a fault: most are meant to be there. "Not seen used since" a date is not '
                     '"unused": it says how far back the logs go. `megalodon keys allow ID` marks one you intend. '
                     'Nothing was changed.')


def allow(ident, root='/', *, path=None):
    """Mark one thing `keys check` raised as intended; it is raised again only if it changes."""
    keys, private, *_ = look(root)
    match = next((f for f in _judge(keys, private, {}) if f['subject'] == ident), None)
    if match is None:
        raise KeysError(f'{ident!r} is not something `megalodon keys check` raises here now; it lists each with its '
                        'allow_as')
    return keep_intended(ident, match['mark'], path or DEFAULT_INTENDED, schema=INTENDED_SCHEMA)
