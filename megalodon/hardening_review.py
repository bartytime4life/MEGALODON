"""Read-only hardening posture checks for this Linux host. Advice only; nothing is changed.

Each check reads one fixed kernel parameter, SSH daemon setting, update
setting or socket table and reports pass, fail, review, unknown or
not_applicable with the observed value and a remediation note. A pass is not
proof the host is secure, and a fail is not proof it is compromised; distro
defaults, containers and deliberate operator choices all affect the result.
Applying a remediation is always a separate operator decision.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import glob
import heapq
import ipaddress
import json
import os
from pathlib import Path
import re
import stat

from .apt_update_evidence import operational_evidence
from .provider_containment import _LISTEN_STATE, _TCP_TABLES, _parse_address

SCHEMA = 'megalodon-hardening-review-v1'
MAX_READ = 64 * 1024
MAX_TABLE_READ = 16 * 1024 * 1024
MAX_APT_FILES = 256
MAX_SSH_INCLUDES = 32
MAX_LISTENERS = 64
MAX_TABLE_LINES = 65536
STATES = ('pass', 'fail', 'review', 'unknown', 'not_applicable')
# (id, path under /proc/sys, accepted values, ATT&CK mitigation, title, remediation)
SYSCTL = (
    ('aslr', 'kernel/randomize_va_space', {'2'}, 'M1050', 'Full address space layout randomization',
     'Set kernel.randomize_va_space = 2 in /etc/sysctl.d/.'),
    ('kptr_restrict', 'kernel/kptr_restrict', {'1', '2'}, 'M1028', 'Kernel pointers hidden from unprivileged users',
     'Set kernel.kptr_restrict = 1 or 2.'),
    ('dmesg_restrict', 'kernel/dmesg_restrict', {'1'}, 'M1028', 'Kernel log restricted to privileged users',
     'Set kernel.dmesg_restrict = 1.'),
    ('ptrace_scope', 'kernel/yama/ptrace_scope', {'1', '2', '3'}, 'M1028', 'Process tracing limited to descendants or administrators',
     'Set kernel.yama.ptrace_scope = 1 or higher; debuggers may then need sudo.'),
    ('protected_symlinks', 'fs/protected_symlinks', {'1'}, 'M1028', 'Symlink following restricted in sticky directories',
     'Set fs.protected_symlinks = 1.'),
    ('protected_hardlinks', 'fs/protected_hardlinks', {'1'}, 'M1028', 'Hardlink creation restricted to owned files',
     'Set fs.protected_hardlinks = 1.'),
    ('suid_dumpable', 'fs/suid_dumpable', {'0'}, 'M1028', 'No core dumps from privileged programs',
     'Set fs.suid_dumpable = 0.'),
    ('syncookies', 'net/ipv4/tcp_syncookies', {'1'}, 'M1037', 'TCP SYN cookies enabled',
     'Set net.ipv4.tcp_syncookies = 1.'),
    ('rp_filter', 'net/ipv4/conf/all/rp_filter', {'1', '2'}, 'M1037', 'Reverse-path filtering of spoofed source addresses',
     'Set net.ipv4.conf.all.rp_filter = 1 (strict) or 2 (loose).'),
    ('ipv4_redirects', 'net/ipv4/conf/all/accept_redirects', {'0'}, 'M1037', 'IPv4 ICMP redirects ignored',
     'Set net.ipv4.conf.all.accept_redirects = 0.'),
    ('ipv6_redirects', 'net/ipv6/conf/all/accept_redirects', {'0'}, 'M1037', 'IPv6 ICMP redirects ignored',
     'Set net.ipv6.conf.all.accept_redirects = 0.'),
    ('source_route', 'net/ipv4/conf/all/accept_source_route', {'0'}, 'M1037', 'Source-routed packets refused',
     'Set net.ipv4.conf.all.accept_source_route = 0.'),
)
# Two names sshd takes for one value, read as one: sshd -T prints prohibit-password as without-password too.
SSH_ALIASES = {'without-password': 'prohibit-password'}
# OpenSSH defaults applied when a keyword is not set before the first Match block.
SSH = (
    # forced-commands-only lets root in only with a key that has a forced command: stricter than prohibit-password.
    ('ssh_root_login', 'permitrootlogin', 'prohibit-password', {'no', 'prohibit-password', 'forced-commands-only'},
     'M1026',
     'SSH root login without a password is refused', 'Set PermitRootLogin no in /etc/ssh/sshd_config.d/.'),
    ('ssh_password_auth', 'passwordauthentication', 'yes', {'no'}, 'M1032',
     'SSH password authentication disabled in favour of keys', 'Set PasswordAuthentication no after confirming key login works.'),
    ('ssh_empty_passwords', 'permitemptypasswords', 'no', {'no'}, 'M1027',
     'SSH refuses accounts with empty passwords', 'Set PermitEmptyPasswords no.'),
)
# Every review emits exactly these checks, in this order; a reader can reject any other set.
CHECK_IDS = tuple(c[0] for c in SYSCTL) + ('ip_forward',) + tuple(c[0] for c in SSH) + ('auto_updates', 'exposed_listeners')


def _now():
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace('+00:00', 'Z')


def _text(value, limit=160):
    value = ''.join(c if c.isprintable() else '?' for c in str(value))
    return value if len(value) <= limit else value[:limit]+'...'


def _read(path, limit=None):
    """Return (text, truncated) for a bounded regular file, without following a final symlink."""
    limit = MAX_READ if limit is None else limit
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, 'O_CLOEXEC', 0))
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError('not a regular file')
        chunks, size = [], 0
        while size <= limit:
            chunk = os.read(fd, limit + 1 - size)
            if not chunk:
                break
            chunks.append(chunk); size += len(chunk)
        data = b''.join(chunks)
        return data[:limit].decode('utf-8', 'replace'), size > limit
    finally:
        os.close(fd)


def _check(check_id, title, state, observed, expected, mitigation, remediation, note=None):
    row = dict(id=check_id, title=title, state=state, observed=_text(observed), expected=expected,
               mitigation=mitigation, remediation=remediation, action_status='not_attempted')
    if note:
        row['note'] = note
    return row


def sysctl_checks(root):
    rows = []
    for check_id, rel, accepted, mitigation, title, remediation in SYSCTL:
        expected = ' or '.join(sorted(accepted))
        try:
            value = _read(Path(root, 'proc/sys', rel))[0].strip()
        except FileNotFoundError:
            rows.append(_check(check_id, title, 'unknown', 'not present', expected, mitigation, remediation,
                               'This kernel does not expose the parameter, or the view is restricted.'))
            continue
        except (OSError, ValueError):
            rows.append(_check(check_id, title, 'unknown', 'unreadable', expected, mitigation, remediation))
            continue
        rows.append(_check(check_id, title, 'pass' if value in accepted else 'fail', value, expected, mitigation, remediation))
    try:
        forward = _read(Path(root, 'proc/sys/net/ipv4/ip_forward'))[0].strip()
    except FileNotFoundError:
        forward = 'not present'
    except (OSError, ValueError):
        forward = 'unreadable'
    if forward in ('not present', 'unreadable'):
        rows.append(_check('ip_forward', 'IPv4 packet forwarding', 'unknown', forward, '0', 'M1037',
                           'Set net.ipv4.ip_forward = 0 unless this host routes for others.'))
    else:
        rows.append(_check('ip_forward', 'IPv4 packet forwarding', 'pass' if forward == '0' else 'review', forward, '0', 'M1037',
                           'Set net.ipv4.ip_forward = 0 unless this host routes for others.',
                           None if forward == '0' else 'Container runtimes, VPNs and routers enable forwarding on purpose.'))
    return rows


_SSH_BLANK = ' \t\r\n'


def _sshd_lines(text):
    """The lines of an sshd configuration file as sshd's load_server_config passes them on: each loses its leading
    spaces, tabs and carriage returns, and a NUL ends a line's text and its newline both, so the next line joins it."""
    pieces = text.split('\n')
    kept = []
    for index, piece in enumerate(pieces):
        start, nul, _ = piece.lstrip(' \t\r').partition('\0')
        kept.append(start if nul or index == len(pieces) - 1 else start + '\n')
    return ''.join(kept).split('\n')


def _sshd_word(text):
    """sshd's strdelim: the first word of `text` and what follows the blanks (and one `=`) after it. A word ends at a
    blank, a `=` or a double quote, and a double quote is dropped and runs the word to the next one; None when that
    quote is not closed."""
    at = next((index for index, char in enumerate(text) if char in _SSH_BLANK + '"='), len(text))
    if at == len(text):
        return text, ''
    if text[at] == '"':
        close = text.find('"', at + 1)
        return None if close < 0 else (text[:at] + text[at + 1:close], text[close + 1:].lstrip(_SSH_BLANK))
    rest = text[at + 1:].lstrip(_SSH_BLANK)
    if text[at] != '=' and rest.startswith('='):
        rest = rest[1:].lstrip(_SSH_BLANK)
    return text[:at], rest


def _sshd_arguments(text):
    """sshd's argv_split: the words of `text`. Single or double quotes may wrap any part of a word; a backslash before
    a quote, a backslash or (outside quotes) a space stands for that character, and is kept before anything else; a
    `#` that starts a word ends the line. None when a quote is not closed."""
    words, at = [], 0
    while at < len(text):
        if text[at] in ' \t':
            at += 1
            continue
        if text[at] == '#':
            break
        word, quote = [], ''
        while at < len(text) and (quote or text[at] not in ' \t'):
            char, after = text[at], text[at + 1:at + 2]
            if char == '\\' and (after in ('\'', '"', '\\') or (after == ' ' and not quote)):
                word.append(after)
                at += 1
            elif char in '"\'' and not quote:
                quote = char
            elif char == quote:
                quote = ''
            else:
                word.append(char)
            at += 1
        if quote:
            return None
        words.append(''.join(word))
    return words


def _sshd_line(line):
    """(keyword, arguments) of a line as sshd's process_server_config_line reads it, or None for a line it skips
    (blank, a comment, or a keyword whose quote is not closed). The arguments are None when sshd refuses the line:
    nothing after the keyword, or a quote left open."""
    word = _sshd_word(line.rstrip(_SSH_BLANK + '\f'))
    if word and not word[0]:
        word = _sshd_word(word[1])
    if not word or not word[0] or word[0].startswith('#'):
        return None
    return word[0].lower(), (_sshd_arguments(word[1]) if word[1] else None)


# Keywords for which sshd refuses a line with an empty argument ("missing argument", "empty argument", "Bad Match
# condition"), wherever it stands on the line.
_SSH_NO_EMPTY = {c[1] for c in SSH} | {'include', 'match'}


def _sshd_glob(pattern):
    """An Include pattern as Python's glob reads it. sshd hands it to glob(3), where a backslash makes the next
    character literal (policy\\?.conf is the file policy?.conf); Python's glob has no escapes, only [?]."""
    out, at = [], 0
    while at < len(pattern):
        if pattern[at] == '\\' and at + 1 < len(pattern):
            out.append(glob.escape(pattern[at + 1]))
            at += 2
        else:
            out.append(pattern[at])
            at += 1
    return ''.join(out)


def _ssh_settings(root):
    """Return {keyword: (value, certain)}, coverage notes, and whether all text was read.

    sshd reads includes in place and keeps the first value of each keyword,
    so any text skipped before a keyword's first value could have set it
    earlier. Such a value is not certain, and an unset keyword after any skip
    has no established default.
    """
    settings, notes, seen = {}, [], set()
    complete = True
    def gap(message):
        nonlocal complete
        notes.append(message); complete = False
    def parse(path, depth):
        if depth > 2 or len(seen) > MAX_SSH_INCLUDES or path in seen:
            gap('Some SSH include files were not read.'); return
        seen.add(path)
        text, truncated = _read(path)
        lines = _sshd_lines(text)
        if truncated:
            # The cut can land inside a directive; only complete lines are parsed. The last line sshd would see runs
            # into the unread text, even past a newline the cut kept, when a NUL before that newline joins them.
            lines = lines[:-1]
        for line in lines:
            if not (read := _sshd_line(line)):
                continue
            key, arguments = read
            if arguments is not None and key in _SSH_NO_EMPTY and '' in arguments:
                # An empty argument (`PermitRootLogin ""`) is one sshd refuses for these keywords, not an unset value.
                arguments = None
            if arguments is None:
                # sshd stops with an error on this line, so what it runs with is not this text.
                gap('sshd refuses a line of its configuration (nothing after the keyword, an empty argument, '
                    'or a quote left open).')
                continue
            value = ' '.join(arguments)
            if key == 'match':
                # The rest of this file is the Match block. A Match in an included file ends with that file, and
                # sshd goes on reading the file that included it ("included files [do not] clobber the containing
                # file's Match state", servconf.c), so only this file stops.
                notes.append('Settings inside Match blocks apply conditionally and were not evaluated.')
                return
            if key == 'include':
                for raw_pattern in map(_sshd_glob, arguments):     # a backslash argv_split keeps escapes for glob(3)
                    pattern = raw_pattern if raw_pattern.startswith('/') else '/etc/ssh/'+raw_pattern
                    # Only follow includes that stay under /etc/ssh.
                    if not os.path.normpath(pattern).startswith('/etc/ssh/'):
                        gap('An SSH include outside /etc/ssh was not read.'); continue
                    matches = heapq.nsmallest(MAX_SSH_INCLUDES + 1, glob.iglob(str(Path(root, pattern.lstrip('/')))))
                    for match in matches[:MAX_SSH_INCLUDES]:
                        try:
                            parse(match, depth+1)
                        except (OSError, ValueError):
                            gap('An SSH include file could not be read.')
                    if len(matches) > MAX_SSH_INCLUDES:
                        gap(f'An SSH include pattern matched more than {MAX_SSH_INCLUDES} files; the rest were not read.')
                continue
            if key not in settings:
                settings[key] = (value.lower(), complete)
        if truncated:
            # The unread tail comes after everything parsed above.
            gap(f'An SSH configuration file is larger than {MAX_READ // 1024} KiB; only its start was read.')
    parse(str(Path(root, 'etc/ssh/sshd_config')), 0)
    return settings, list(dict.fromkeys(notes)), complete


def ssh_checks(root):
    path = Path(root, 'etc/ssh/sshd_config')
    if not os.path.lexists(path):
        return [_check(c[0], c[5], 'not_applicable', 'no sshd_config', ' or '.join(sorted(c[3])), c[4], c[6],
                       'The OpenSSH server configuration is not present.') for c in SSH]
    try:
        settings, notes, complete = _ssh_settings(root)
    except (OSError, ValueError):
        return [_check(c[0], c[5], 'unknown', 'unreadable', ' or '.join(sorted(c[3])), c[4], c[6]) for c in SSH]
    rows = []
    for check_id, key, default, accepted, mitigation, title, remediation in SSH:
        value, certain = settings.get(key, (None, complete))
        note = ' '.join(notes) or None
        if value is None and not complete:
            # The keyword may be set in text that was not read; the default is not established.
            rows.append(_check(check_id, title, 'unknown', 'not set in the configuration that was read',
                               ' or '.join(sorted(accepted)), mitigation, remediation, note))
            continue
        if not certain:
            # Text skipped before this value could hold an earlier, winning value.
            rows.append(_check(check_id, title, 'unknown', f'{value} (an earlier unread section may set it first)',
                               ' or '.join(sorted(accepted)), mitigation, remediation, note))
            continue
        observed = value if value is not None else f'{default} (OpenSSH default; not set)'
        effective = value or default
        rows.append(_check(check_id, title, 'pass' if SSH_ALIASES.get(effective, effective) in accepted else 'fail',
                           observed,
                           ' or '.join(sorted(accepted)), mitigation, remediation, note))
    return rows


def update_checks(root):
    directory = Path(root, 'etc/apt/apt.conf.d')
    main = Path(root, 'etc/apt/apt.conf')
    title = 'Automatic security updates'
    advice = 'Review effective APT configuration and automatic-update execution.'
    def row(state, observed, note=None):
        return [dict(_check('auto_updates', title, state, observed, 'configured and verified', 'M1051', advice, note),
                     update_evidence=operational_evidence(root))]
    if not directory.is_dir() and not os.path.lexists(main):
        return row('unknown', 'APT configuration unavailable',
                   'The configuration view is absent; platform applicability is not established.')
    if any(p.is_symlink() for p in (Path(root, 'etc'), directory.parent, directory)):
        return row('unknown', 'APT configuration path is indirect')
    settings, notes = {}, []
    total = 0
    def names():
        nonlocal total
        with os.scandir(directory) as entries:
            for entry in entries:
                if _apt_reads(entry.name):
                    total += 1
                    yield entry.name
    try:
        files = [directory/name for name in heapq.nsmallest(MAX_APT_FILES, names())] if directory.is_dir() else []
    except OSError:
        return row('unknown', 'APT configuration directory unreadable')
    if total > MAX_APT_FILES:
        notes.append(f'Only the first {MAX_APT_FILES} of {total} APT configuration files were read.')
    if os.path.lexists(main):
        files.append(main)
    unread = 0
    for path in files:
        try:
            text, truncated = _read(path)
            if truncated or '\ufffd' in text:
                raise ValueError('incomplete text')
            settings.update(_apt_options(text))
        except (OSError, ValueError):
            unread += 1
    if unread:
        notes.append(f'{unread} APT configuration files could not be fully read.')
    if any(k == 'dir' or k.startswith(('dir::etc', 'binary::')) for k in settings):
        notes.append('Redirected configuration paths or binary-specific options were not evaluated.')
    if notes:
        return row('unknown', 'APT configuration incomplete', ' '.join(notes))
    enable = settings.get('apt::periodic::enable', '1')
    interval = settings.get('apt::periodic::unattended-upgrade')
    # apt.systemd.daily asks `[ $AutoAptEnable -eq 0 ]`, the value unquoted: `00`, `-0` and `+0` are 0 too.
    words = _shell_words(enable)
    enable_number = _dash_number(words[0], arithmetic=False) if len(words) == 1 else None
    if enable_number == 0:
        return row('fail', f'disabled by APT::Periodic::Enable "{words[0]}"')
    if enable_number is None:
        return row('unknown', 'unsupported periodic enable value')
    if interval is None:
        return row('fail', 'not configured')
    if not _interval_runs(interval):
        if re.fullmatch(r'0+[smhd]', interval):
            return row('unknown', 'zero interval with unit requires installed APT verification')
        return row('fail', 'disabled', 'Interval is disabled or is not a supported interval.')
    return row('review', 'configured; execution unverified',
               'Default static APT configuration only; invocation overrides, timers and execution are not verified.')


def _apt_reads(name):
    return re.fullmatch(r'[A-Za-z0-9_:-][A-Za-z0-9_.:-]*', name) is not None and (
        '.' not in name or name.endswith('.conf'))


_APT_TOKEN = re.compile(
    r'\s+|/\*.*?\*/|//[^\n]*|#(?:include|clear)\b|#[^\n]*|"(?:[^"\\]|\\.)*"|[{};]|[^\s{};"#]+',
    re.S,
)


def _apt_options(text):
    """Read bounded static assignments and scopes, not arbitrary includes or invocation overrides.

    Unsupported directives and malformed syntax make the entire observation uncertain.
    Anonymous list entries are not interpreted as scalar assignments.
    """
    scope, pending, options = [], [], {}
    pos = 0
    for match in _APT_TOKEN.finditer(text):
        if match.start() != pos:
            raise ValueError('invalid token')
        pos = match.end()
        token = match.group()
        if token.startswith(('#include', '#clear')):
            raise ValueError('unsupported APT directive')
        if token.isspace() or token.startswith(('#', '//', '/*')):
            if token.startswith('/*') and not token.endswith('*/'):
                raise ValueError('unclosed comment')
            continue
        if token == '{':
            if len(pending) != 1 or not re.fullmatch(r'[A-Za-z0-9_.:+-]+', pending[0]):
                raise ValueError('invalid scope')
            if len(scope) >= 32:
                raise ValueError('scope limit')
            scope.append(pending.pop().lower())
        elif token == '}':
            if pending or not scope:
                raise ValueError('invalid scope close')
            scope.pop()
        elif token == ';':
            if len(pending) == 2:
                key, value = pending
                if not re.fullmatch(r'[A-Za-z0-9_.:+-]+', key):
                    raise ValueError('invalid key')
                options['::'.join(scope + [key.lower()])] = value[1:-1] if value.startswith('"') else value
            elif pending and not (scope and len(pending) == 1 and pending[0].startswith('"')):
                raise ValueError('invalid statement')
            pending.clear()
        else:
            pending.append(token)
            if len(pending) > 2:
                raise ValueError('unsupported statement')
    if pos != len(text) or scope or pending:
        raise ValueError('unfinished APT configuration')
    return options


_DASH_ARITHMETIC = re.compile(r'[+-]?(?:0[xX][0-9a-fA-F]+|0[0-7]*|[1-9][0-9]*)')
_DASH_TEST = re.compile(r'[+-]?[0-9]+')


def _shell_words(value):
    """value as an unquoted shell word list: split at spaces, tabs and newlines."""
    return [word for word in re.split(r'[ \t\n]+', value) if word]


def _dash_number(text, *, arithmetic):
    """The number dash reads from text, or None where it stops with an error. In `$(( ))` it reads a variable as
    strtoimax with base 0 does (`010` is octal, `08` no number, `0x1f` hex); `test`'s `-eq` and `-ge` take base 10.
    Either way the whole text must be read, and fit in 64 bits; leading zeros don't count towards that."""
    if not (_DASH_ARITHMETIC if arithmetic else _DASH_TEST).fullmatch(text):
        return None
    digits = text.lstrip('+-')
    if not arithmetic:
        base = 10
    elif digits[:2] in ('0x', '0X'):
        base = 16
    else:
        base = 8 if digits.startswith('0') else 10
    significant = (digits[2:] if base == 16 else digits).lstrip('0') or '0'
    if len(significant) > 22:  # past 64 bits in any of these bases, and too long for int() to read
        return None
    value = -int(significant, base) if text.startswith('-') else int(significant, base)
    return value if -2 ** 63 <= value < 2 ** 63 else None


def _interval_runs(value):
    """Whether an APT::Periodic interval runs its job, as apt.systemd.daily's check_stamp reads it under dash.
    The value is passed unquoted, so only its first word counts. `always` runs, and `0` turns the job off. A
    number with `s` after it is compared as it is, in base 10. Otherwise, after `m`, `h` or `d` is taken off, it
    is multiplied out in `$(( ))`: there `010` is octal, and `08`, `1H` or `ALWAYS` stop the script with an error,
    once it has run once. An interval of `00`, `-1` or `d` is 0 seconds or less, and runs each day. An empty value
    is read as off, as these checks always have, although apt.systemd.daily runs it each day too."""
    words = _shell_words(value)
    if not words:
        return False
    interval = words[0]
    if interval == 'always':
        return True
    if interval == '0':
        return False
    if interval.endswith('s'):
        return _dash_number(interval[:-1], arithmetic=False) is not None
    number = interval[:-1] if interval[-1:] in ('m', 'h', 'd') else interval
    return number == '' or _dash_number(number, arithmetic=True) is not None


def _loopback(address):
    value = ipaddress.ip_address(address)
    mapped = getattr(value, 'ipv4_mapped', None)
    return value.is_loopback or bool(mapped and mapped.is_loopback)


def listeners(root):
    """Return non-loopback TCP listeners and whether both tables were fully read."""
    found, complete = [], True
    for family, rel, length in _TCP_TABLES:
        try:
            # Busy hosts have large tables; a cut-off read is reported, never treated as complete.
            text, truncated = _read(Path(root, rel.lstrip('/')), MAX_TABLE_READ)
        except FileNotFoundError:
            # A missing IPv4 table means procfs is unavailable; a missing IPv6
            # table is complete only when IPv6 itself is absent.
            if family != 'ipv6' or os.path.lexists(Path(root, 'proc/net/if_inet6')):
                complete = False
            continue
        except (OSError, ValueError):
            complete = False; continue
        lines = text.splitlines()
        if truncated or len(lines) > MAX_TABLE_LINES:
            complete = False
            lines = lines[:MAX_TABLE_LINES] if not truncated else lines[:-1][:MAX_TABLE_LINES]
        lines = lines[1:]
        for line in lines:
            fields = line.split()
            if len(fields) < 4 or fields[3] != _LISTEN_STATE or ':' not in fields[1]:
                continue
            address_hex, _, port_hex = fields[1].partition(':')
            address = _parse_address(address_hex, length)
            try:
                port = int(port_hex, 16)
            except ValueError:
                continue
            if address is None or _loopback(address):
                continue
            row = dict(family=family, address=address, port=port)
            if row not in found:
                found.append(row)
            if len(found) >= MAX_LISTENERS:
                return found, False
    return found, complete


def listener_checks(root):
    found, complete = listeners(root)
    title, remediation = 'No TCP services listen beyond this computer', 'Stop or bind to 127.0.0.1 any service that need not be reachable from the network.'
    partial = None if complete else 'The socket tables were not fully read, so other listeners may exist.'
    if not found:
        return [dict(_check('exposed_listeners', title, 'pass' if complete else 'unknown',
                            'none' if complete else 'socket table not fully read', 'none', 'M1042', remediation, partial),
                     listeners_complete=complete)]
    shown = ', '.join(f"{r['address']}:{r['port']}" for r in found[:12]) + (' ...' if len(found) > 12 else '')
    note = ' '.join(filter(None, ['Listening is not exposure: a firewall may still block these ports. '
                                  'Process names need root and are not shown.', partial]))
    return [dict(_check('exposed_listeners', title, 'review', shown, 'none', 'M1042', remediation, note),
                 listeners=found, listeners_complete=complete)]


def review(root='/', now=_now):
    checks = sysctl_checks(root) + ssh_checks(root) + update_checks(root) + listener_checks(root)
    return dict(schema=SCHEMA, reviewed_at=now(), checks=checks,
                summary={state: sum(c['state'] == state for c in checks) for state in STATES},
                action_authority='none',
                limitations=['Checks read live settings; a value changed at runtime may differ from boot configuration.',
                             'A pass does not establish that the host is secure; a fail does not establish compromise.',
                             'Firewall rules, root-only files and per-interface overrides are not evaluated.'])


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.parse_args(argv)
    try:
        print(json.dumps(review(), indent=2))
        return 0
    except (OSError, ValueError, TypeError, KeyError, RecursionError) as exc:
        print('Hardening review unavailable: '+_text(exc))
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
