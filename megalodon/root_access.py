"""Who can become root on this machine, and by which rule, group or missing password.

The other checks say what changed. This one says what is already there: a sudo
rule that opens a root shell, a member of the ``docker`` or ``disk`` group, an
account with no password. Each way to root is listed with the file and line that
grants it. Most are meant to be there, and only two things are raised as
findings: an account with an empty password, and a rule that looks narrow but
gives all of root.

Sudo's rules are read by sudo's own tool, ``cvtsudoers``, never by a parser of
ours. Where it is missing, refuses the rules or answers in a form that cannot be
read, the rules are unknown, and the report says so.

Nothing is run as another account, no sudo rule is tried and nothing is changed.
A password field is looked at only to see whether it is empty: it is never kept
or printed.
"""
from __future__ import annotations

from datetime import datetime, timezone
import fnmatch
import hashlib
import json
import os
from pathlib import Path
import posixpath
import re
import stat
import subprocess
import tempfile

from . import posix_acl
from .container_watch import ROOT_GROUPS as RUNTIME_GROUPS, _group_members, _ids, _nss_number, _open_sockets, _socket_access
from .hardening_drift import _SUDO_INCLUDE, _resolve, _sudoers_folder

SCHEMA = 'megalodon-root-access-v1'
INTENDED_SCHEMA = 'megalodon-root-access-intended-v1'
DEFAULT_INTENDED = '~/.config/megalodon/root-access.json'

# Ubuntu installs the classic sudo beside sudo-rs as *.ws: its reader answers for the same file.
READERS = ('/usr/bin/cvtsudoers', '/usr/sbin/cvtsudoers', '/usr/bin/cvtsudoers.ws', '/usr/local/bin/cvtsudoers')
SUDOERS = ('/etc/sudoers', '/usr/etc/sudoers')      # the second is where openSUSE keeps the one it ships
READER_SECONDS = 20
MAX_OUTPUT = 16 * 1024 * 1024
MAX_FILE = 4 * 1024 * 1024
MAX_ACCOUNTS = 5000
MAX_WAYS = 2000
MAX_INTENDED = 2000
NO_LOGIN = frozenset({'nologin', 'false', 'sync', 'halt', 'shutdown'})
# A member of `disk` reads and writes the drives themselves, past every file permission.
GROUPS = (*RUNTIME_GROUPS, 'disk')
GROUP_WHY = {'disk': 'can read and write the drives directly, past every file permission'}
RUNTIME_WHY = 'can start a container that holds the whole machine, without asking sudo'

RULES = {
    'EMPTY_PASSWORD': ('HIGH', ('T1078.003',), 'An account has an empty password: anyone at a login prompt that accepts '
                                                'one is in.'),
    'ROOT_BY_NARROW_RULE': ('HIGH', ('T1548.003',), 'A sudo rule looks narrow but gives all of root.'),
    'INTENDED_ACCESS_CHANGED': ('MEDIUM', ('T1548.003',), 'A way to root you marked as intended is not what it was.'),
}

# Programs that hand over a root shell, or write any file, when sudo runs them. Each was read in the program's own
# manual (docs/root-access.md links them). 'always': also with fixed arguments, since it takes commands while it
# runs. 'free': only where the rule leaves the arguments open. `writes`: it can change any file by itself, so sudo's
# NOEXEC does not hold it.
SHELLS = {
    'vi': ('always', True), 'vim': ('always', True), 'nano': ('always', True), 'emacs': ('always', True),
    'ed': ('always', True), 'less': ('always', False), 'more': ('always', False), 'man': ('always', False),
    'git': ('always', True), 'visudo': ('always', True),
    'sh': ('free', True), 'bash': ('free', True), 'dash': ('free', True), 'zsh': ('free', True),
    'env': ('free', False), 'xargs': ('free', False), 'find': ('free', True), 'awk': ('free', True),
    'sed': ('free', True), 'tar': ('free', True), 'tee': ('free', True), 'cp': ('free', True), 'dd': ('free', True),
    'rsync': ('free', True), 'python': ('free', True), 'perl': ('free', True), 'ruby': ('free', True),
    'systemctl': ('free', True), 'docker': ('free', True), 'apt': ('free', True), 'apt-get': ('free', True),
    'dnf': ('free', True), 'su': ('free', True), 'passwd': ('free', True), 'usermod': ('free', True),
    'chmod': ('free', True), 'chown': ('free', True), 'mv': ('free', True), 'mount': ('free', True),
    'crontab': ('free', True),
}
SAME_PROGRAM = {'gawk': 'awk', 'mawk': 'awk', 'rnano': 'nano', 'rvim': 'vim', 'view': 'vi', 'vimdiff': 'vim',
                'nvim': 'vim', 'vim.basic': 'vim', 'vim.tiny': 'vim', 'podman': 'docker'}
NOT_FOLLOWED = 'the rule is a regular expression this check cannot follow'
PROGRAM_FOLDERS = ('/usr/bin', '/bin', '/usr/sbin', '/sbin', '/usr/local/bin')
EDITORS = frozenset({'vi', 'vim', 'nano', 'emacs', 'ed', 'tee', 'sed'})
# With nothing but options, or nothing at all, these are a root shell.
INTERPRETERS = frozenset({'sh', 'bash', 'dash', 'zsh', 'python', 'perl', 'ruby'})
# Files whose contents decide who is root or what root runs: editing one, even with sudoedit, is root.
ROOT_FILES = ('/etc/sudoers', '/etc/sudoers.d/*', '/etc/passwd', '/etc/shadow', '/etc/group', '/etc/gshadow',
              '/etc/crontab', '/etc/cron.*', '/var/spool/cron/*', '/etc/systemd/*', '/etc/pam.d/*', '/etc/ld.so.*',
              '/etc/profile', '/etc/profile.d/*', '/etc/ssh/sshd_config*', '/root/*', '/etc/environment')
# The same places for a sudoedit rule with a wildcard, which names none of them: files, then folders.
ROOT_PLACES = tuple(tuple(name.split('/')[1:]) for name in (
    '/etc/sudoers', '/etc/passwd', '/etc/shadow', '/etc/group', '/etc/gshadow', '/etc/crontab', '/etc/profile',
    '/etc/environment', '/etc/ld.so.conf', '/etc/ld.so.preload', '/etc/ssh/sshd_config', '/etc/sudoers.d/',
    '/etc/cron.d/', '/etc/cron.hourly/', '/etc/cron.daily/', '/etc/cron.weekly/', '/etc/cron.monthly/',
    '/var/spool/cron/', '/etc/systemd/', '/etc/pam.d/', '/etc/ld.so.conf.d/', '/etc/profile.d/',
    '/etc/ssh/sshd_config.d/', '/root/'))
JUDGEMENTS = {
    'full': 'all of root',
    'full_with_exceptions': 'all of root: a rule for everything cannot keep a few programs out, since a copy under '
                            'another name still runs',
    'shell': 'opens a root shell or writes any file',
    'changeable': 'runs something this account can change',
    'edits_root': 'edits a file that decides who is root or what root runs',
    'command': 'one command as root, not judged further',
    'needs_root_password': 'everything, but sudo asks for root\'s own password here',
}
_RANK = ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO')
_WILD = re.compile(r'(?<!\\)[*?\[]')


class AccessError(ValueError):
    pass


def _now():
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace('+00:00', 'Z')


def _text(root, name):
    """A small system file's text, or None where it is not there. OSError where it cannot be read."""
    path = Path(root, name.lstrip('/'))
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
    except (FileNotFoundError, NotADirectoryError):
        return None
    with os.fdopen(fd, 'rb') as stream:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(0, 'it is not a regular file')
        data = stream.read(MAX_FILE + 1)
    if len(data) > MAX_FILE:
        raise OSError(0, 'it is too large')
    return data.decode('utf-8', 'surrogateescape')


# ---------------------------------------------------------------- accounts

def accounts(root='/'):
    """{name: dict(uid, gid, shell, field)} from /etc/passwd as glibc reads it: the first line with a name counts."""
    found = {}
    for raw in (_text(root, '/etc/passwd') or '').split('\n'):
        line = raw.split('\0', 1)[0].lstrip(' \t\v\f\r')
        fields = line.split(':', 6)
        if len(fields) < 4 or not fields[0] or line[0] in '#+-' or fields[0] in found:
            continue
        uid, gid = _nss_number(fields[2]), _nss_number(fields[3])
        if uid is None or gid is None:
            continue
        fields += [''] * (7 - len(fields))
        found[fields[0]] = dict(uid=uid, gid=gid, shell=fields[6], field=fields[1])
    return found


def _can_sign_in(account):
    return posixpath.basename(account['shell'] or '/bin/sh') not in NO_LOGIN


def _accounts_open_to_all(root, people, gaps):
    """The accounts with no password at all. Only whether the field is empty leaves this function."""
    empty = {name for name, account in people.items() if account['field'] == ''}
    shadowed = {name for name, account in people.items() if account['field'] == 'x'}
    try:
        text = _text(root, '/etc/shadow')
    except OSError:
        text = None
        gaps.append('/etc/shadow cannot be read, so accounts with an empty password are not known; run as root')
    seen = set()
    for line in (text or '').split('\n'):
        name, mark, rest = line.partition(':')
        if mark and name not in seen:
            seen.add(name)
            if name in shadowed and rest.partition(':')[0] == '':
                empty.add(name)
    return sorted(empty)


def _directory_gap(root, gaps):
    """Accounts kept in a directory (LDAP, Active Directory) are not in /etc/passwd."""
    try:
        switch = _text(root, '/etc/nsswitch.conf') or ''
    except OSError:
        return
    named = set()
    for line in switch.splitlines():
        name, mark, sources = line.partition('#')[0].partition(':')
        if mark and name.strip() in ('passwd', 'group', 'sudoers'):
            named |= set(sources.split()) & {'sss', 'ldap', 'winbind', 'nis', 'nisplus'}
    # Fedora names sss whether or not anything serves it: without its settings it answers nothing.
    if 'sss' in named and not Path(root, 'etc/sssd/sssd.conf').exists():
        named.discard('sss')
    if named:
        gaps.append(f'accounts, groups or sudo rules may also come from a directory ({", ".join(sorted(named))}), '
                    'which is not read')


# ---------------------------------------------------------------- what an account can change

def _can_change(root, path, account, gids):
    """The part of `path` this account could change so that root runs something of its own: the file, or a folder on
    the way to it, as named and as it resolves. None where there is none."""
    real = os.path.realpath(root)
    uid = account['uid']

    def writes(here, info):
        if info.st_uid == uid:
            return True
        entries = None
        if info.st_mode & 0o020:
            try:
                entries = posix_acl.read(here)
            except (OSError, ValueError):
                entries = None
        if entries is not None:
            return posix_acl.allows(entries, uid, gids, info.st_gid, 0o2)
        return bool(info.st_mode & (0o020 if info.st_gid in gids else 0o002))

    for start in dict.fromkeys(p for p in (posixpath.normpath(path), _resolve(real, path)) if p):
        current, child = start, None
        while True:
            here = Path(real, current.lstrip('/'))
            try:
                info = os.stat(here)
            except (OSError, ValueError):
                info = None
            if info is not None and writes(here, info):
                sticky = stat.S_ISDIR(info.st_mode) and info.st_mode & stat.S_ISVTX and info.st_uid != uid
                # In a sticky folder (/tmp) only its own entries can be swapped, or one that is not there yet added.
                if not sticky or child is None or not os.path.lexists(child) or os.lstat(child).st_uid == uid:
                    return current
            if current == '/':
                break
            child, current = here, posixpath.dirname(current)
    return None


# ---------------------------------------------------------------- sudo's rules

def _reader():
    for path in READERS:
        try:
            info = os.stat(path)
        except OSError:
            continue
        if stat.S_ISREG(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022 and info.st_mode & 0o111:
            return path
    return None


def _convert(path, reader=None):
    """sudo's own reading of the rules, aliases written out, or AccessError with why there is none."""
    reader = reader or _reader()
    if reader is None:
        raise AccessError('sudo\'s own reader (cvtsudoers) is not installed')
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        try:
            code = subprocess.run([reader, '-c', '/dev/null', '-e', '-f', 'json', str(path)], stdin=subprocess.DEVNULL,
                                  stdout=out, stderr=err, timeout=READER_SECONDS, check=False, cwd='/',
                                  env=dict(PATH='/usr/bin:/bin', LC_ALL='C.UTF-8')).returncode
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise AccessError(f'sudo\'s own reader (cvtsudoers) did not finish: {type(exc).__name__}') from None
        out.seek(0), err.seek(0)
        data, said = out.read(MAX_OUTPUT + 1), err.read(300).decode('utf-8', 'replace').strip().split('\n')[0]
    if code:
        raise AccessError(f'sudo\'s own reader (cvtsudoers) refused the rules: {said or f"exit {code}"}')
    if len(data) > MAX_OUTPUT:
        raise AccessError('the sudo rules are too many to read')
    try:
        value = json.loads(data)
        if type(value) is not dict:
            raise ValueError
    except (ValueError, RecursionError):
        # Some versions write a rule with CWD= or CHROOT= in a form that is not JSON.
        raise AccessError('sudo\'s own reader (cvtsudoers) gave an answer that cannot be read; a rule with CWD= or '
                          'CHROOT=, or one that names an alias no line defines, can cause this') from None
    return value


def _rule_lines(root, path, depth=0, seen=None):
    """[(file, line number)] of the lines that hold a rule, in the order sudo reads them: only to name the place. What
    a line means is cvtsudoers' to say, and the places are used only where their number matches its answer."""
    seen = set() if seen is None else seen
    if path in seen or depth > 128:
        return []
    seen.add(path)
    try:
        text = _text(root, path) or ''
    except OSError:
        return []
    found, joined, start = [], '', 0
    for number, raw in enumerate(text.split('\n'), 1):
        start = start if joined else number
        if raw.endswith('\\'):
            joined += raw[:-1] + ' '
            continue
        line, joined = joined + raw, ''
        include = _SUDO_INCLUDE.match(line)
        if include:
            target = re.sub(r'\\(.)', r'\1', include.group(2) if include.group(2) is not None else include.group(3))
            target = posixpath.normpath(posixpath.join(posixpath.dirname(path), target))
            for each in _sudoers_folder(root, target) if include.group(1) else [target]:
                found += _rule_lines(root, each, depth + 1, seen)
            continue
        bare = line.strip()
        if not bare or re.match(r'#(?!\d)', bare) or re.match(r'(Defaults|(User|Host|Cmnd|Cmd|Runas)_Alias)\b', bare):
            continue
        found.append((path, start))
    return found


def _who_matches(entries, name, uid, gids, groups, gaps):
    """Whether a rule's list of accounts names this one: (matches, only because it names everyone). The last entry
    that fits decides, as in sudo."""
    matched, everyone = False, False
    for entry in entries:
        kind = next((key for key in entry if key != 'negated'), None)
        value, no = entry.get(kind), entry.get('negated') is True
        if kind == 'username':
            fits = value == 'ALL' or value == name
        elif kind == 'userid':
            fits = uid is not None and value == uid
        elif kind == 'usergroup':
            fits = value in groups
        elif kind == 'usergid':
            fits = value in gids
        else:
            gaps.add(f'a sudo rule names a {kind or "list"} this check does not look up')
            continue
        if fits:
            matched, everyone = not no, value == 'ALL' and not no
    return matched, everyone


def _here(entries, hosts, gaps):
    """Whether a rule is for this computer."""
    here = False
    for entry in entries:
        kind = next((key for key in entry if key != 'negated'), None)
        if kind == 'hostname':
            value = str(entry[kind])
            if value == 'ALL' or any(fnmatch.fnmatchcase(h.lower(), value.lower()) for h in hosts):
                here = entry.get('negated') is not True
        else:
            gaps.add('a sudo rule is for a network or a netgroup, and whether that is this computer is not known')
    return here


def _as_root(spec, default):
    """Whether a rule's commands may run as root, and the root-equivalent groups they may run as."""
    users = spec.get('runasusers')
    groups = sorted({str(g.get('usergroup')) for g in spec.get('runasgroups') or ()} & set(GROUPS))
    if users is None:
        return default in ('root', '#0'), groups
    allowed = False
    for entry in users:
        if entry.get('username') in ('ALL', 'root') or entry.get('userid') == 0:
            allowed = entry.get('negated') is not True
    return allowed, groups


def _options(spec):
    found = {}
    for option in spec.get('Options') or ():
        if isinstance(option, dict):
            found.update(option)
    return found


def _expired(options, now=None):
    moment = (now or datetime.now(timezone.utc)).strftime('%Y%m%d%H%M%S')
    until = re.match(r'\d{14}Z$', str(options.get('notafter', '')))
    return bool(until) and str(options['notafter'])[:14] < moment


def _defaults(value, gaps):
    """The Defaults that decide whose password sudo asks for, as [(accounts they bind, options)]."""
    found = []
    for entry in value.get('Defaults') or ():
        options = {k: v for k, v in _options(entry).items()
                   if k in ('authenticate', 'targetpw', 'rootpw', 'runaspw', 'runas_default')}
        if not options:
            continue
        binding = entry.get('Binding')
        if binding and not all(set(b) & {'username', 'userid', 'usergroup', 'usergid'} for b in binding):
            gaps.add('a sudo Defaults line about passwords is for some commands or computers only, and is not judged')
            continue
        found.append((binding, options))
    return found


def _fits_regex(pattern, path):
    """Whether sudo's regular expression for a program fits this path, or None where it cannot be told."""
    fold = re.IGNORECASE if pattern.startswith('^(?i)') else 0
    pattern = '^' + pattern[5:] if fold else pattern
    if re.search(r'\[([:.=])[^]]*\1\]|\(\?|\\[A-Za-z0-9<>]', pattern):        # not the same in sudo's kind and in Python's
        return None
    try:
        return re.search(pattern, path, fold) is not None
    except re.error:
        return None


def _programs(root, folder):
    """The names a pattern is tried on: programs that can open a shell under their usual names, and what is there now."""
    names = [*SHELLS, *SAME_PROGRAM, 'python2', 'python3', *(f'python3.{n}' for n in range(30))]
    try:
        names += [n for n in sorted(os.listdir(Path(root, folder.lstrip('/')))) if _base(n) in SHELLS]
    except OSError:
        pass                # not there, or not for this account to list: the usual names are tried all the same
    return list(dict.fromkeys(names))


def _base(name):
    """The program a name stands for: python3.12 is python, vim.basic is vim."""
    name = posixpath.basename(name)
    name = SAME_PROGRAM.get(name, name)
    bare = re.sub(r'[-.]?\d[\d.]*$', '', name)
    return bare if bare in SHELLS else name


def _fits_part(text, pattern):
    """Whether one part of a path, between slashes, fits sudo's pattern for it."""
    return fnmatch.fnmatchcase(text, re.sub(r'\\(.)', r'[\1]', pattern))


def _edits_root(target):
    """Whether a sudoedit rule takes in a file that decides who is root.

    sudo matches all the file names as one text. A wildcard there never crosses a slash, but it does
    take in a space, so a rule with enough stars also fits a second file."""
    words = re.split(r'(?<!\\) +', target)
    if any(fnmatch.fnmatchcase(word, pattern) for word in words for pattern in ROOT_FILES):
        return True
    if not _WILD.search(target):
        return False
    # Python's patterns have no [[:alpha:]], read here as any one character, and write [^a] as [!a].
    target = re.sub(r'(?<!\\)\[[^]]*\[:\w+:\][^]]*\]', '?', target)
    parts = re.sub(r'(?<!\\)\[\^', '[!', target).split('/')
    for at, before in enumerate(parts[:-1]):
        end = re.search(r'(?<!\\)(?:[ *?]|\[!?\]?[^]]*\])$', before)
        if at and not (end and _fits_part(' ', end.group())):
            continue        # no new file name can start at this slash
        for place in ROOT_PLACES:
            here = parts[at + 1:at + 1 + len(place)]
            if len(here) < len(place) or not all(map(_fits_part, place[:-1], here)):
                continue
            last = re.split(r'(?<!\\) ', here[-1])[0]
            more = last == here[-1] and at + 1 + len(place) < len(parts)        # another file must follow it
            if not place[-1] or _fits_part(place[-1] + ' ' * more, last):
                return True
    return False


def _judge_command(root, command, account, gids, noexec):
    """(judgement, why, safer choice) for one command root may run for this account."""
    program, _, rest = command.partition(' ')
    if program in ('list', 'ALL'):
        return ('full', None, None) if program == 'ALL' else (None, None, None)
    if program == 'sudoedit':
        target = rest.strip()
        if not target or (_WILD.search(target) and not target.startswith('/')) or _edits_root(target):
            return 'edits_root', f'{target or "any file"} decides who is root or what root runs', None
        changed = None if _WILD.search(target) else _can_change(root, target, account, gids)
        why = f'the account can change {changed}, and could point the name at another file' if changed else None
        return ('edits_root', why, None) if changed and changed != target else ('command', None, None)
    free = not rest or bool(_WILD.search(rest)) or command.startswith('^')
    if command.startswith('^') or _WILD.search(program) or program.endswith('/'):
        # A pattern or a folder: what it lets in is what is there, now or later.
        folder = posixpath.dirname(re.split(r'[*?\[(\\^$]', program.lstrip('^'), maxsplit=1)[0]) or '/'
        changed = _can_change(root, folder + '/x', account, gids)
        if changed:
            return 'changeable', f'the account can change {changed}', None
        if command.startswith('^') or folder in ('/', '/usr', *PROGRAM_FOLDERS):
            if command.startswith('^'):
                # A pattern may start anywhere, so the usual folders are tried too.
                free = not rest or bool(re.search(r'(?<!\\)[.*+?\[(|{]', rest))
                tried = [(n, _fits_regex(program, f'{f}/{n}')) for f in dict.fromkeys((folder.rstrip('/'), *PROGRAM_FOLDERS))
                         for n in _programs(root, f or '/') if free or SHELLS[_base(n)][0] == 'always']
                if any(fits is None for _, fits in tried):
                    return 'command', NOT_FOLLOWED, None
                known = list(dict.fromkeys(n for n, fits in tried if fits))
            else:
                pattern = program + '*' if program.endswith('/') else program
                known = [n for n in _programs(root, folder) if fnmatch.fnmatchcase(f'{folder}/{n}', pattern)]
            if known:
                more = ' and other programs that open a shell' if len(known) > 1 else ', which opens a shell'
                return 'shell', f'the rule takes in {known[0]}{more}', None
        return 'command', 'the rule takes in every program its pattern fits', None
    changed = _can_change(root, program, account, gids)
    if changed:
        return 'changeable', f'the account can change {changed}', None
    name = _base(program)
    if name in INTERPRETERS | {'su'} and not free:
        words = [word for word in rest.split() if not word.startswith('-') and word != '""']
        if not words or (name == 'su' and words == ['root']):
            return 'shell', f'{name}: it is a root shell', None
        changed = name != 'su' and words[0].startswith('/') and _can_change(root, words[0], account, gids)
        if changed:
            return 'changeable', f'the account can change {changed}', None
    when, writes = SHELLS.get(name, (None, False))
    if when == 'always' or (when == 'free' and free and rest.strip() != '""'):
        if not noexec or writes:
            how = 'takes commands while it runs' if when == 'always' else 'its arguments are left open'
            one = rest.strip()
            safer = f'sudoedit {one}' if name in EDITORS and one.startswith('/') and not _WILD.search(one) \
                and ' ' not in one else None
            return 'shell', f'{name}: {how}', safer
    return 'command', None, None


def _covers(later, command):
    """Whether a later entry of sudo's rules decides for everything this one allows."""
    return later == 'ALL' or later == command or later == command.partition(' ')[0]


def _sudo_entries(value, places, hosts, gaps):
    """The rules for this computer, flat and in order: each command with its accounts, options and place."""
    specs = value.get('User_Specs') or []
    exact = len(places) == len(specs)
    entries = []
    for index, spec in enumerate(specs):
        if not _here(spec.get('Host_List') or (), hosts, gaps):
            continue
        for commands in spec.get('Cmnd_Specs') or ():
            options = _options(commands)
            if _expired(options):
                continue
            listed = commands.get('Commands') or ()
            if not listed or not all(isinstance(c.get('command'), str) for c in listed):
                gaps.add('a sudo rule names commands no line defines, and is not judged')
            for command in listed:
                text = command.get('command')
                if isinstance(text, str):
                    entries.append(dict(users=spec.get('User_List') or (), spec=commands, options=options,
                                        command=' '.join(text.split()), no=command.get('negated') is True,
                                        place='{}:{}'.format(*places[index]) if exact else 'the sudo rules'))
    return entries


def _password(options, defaults, name, uid, gids, groups):
    """'none', 'own' or 'root': whose password sudo asks this account for."""
    ask, settings = options.get('authenticate'), {}
    for binding, found in defaults:
        if binding is None or _who_matches(binding, name, uid, gids, groups, set())[0]:
            settings.update(found)
    if ask is False or (ask is None and settings.get('authenticate') is False):
        return 'none'
    return 'root' if any(settings.get(k) is True for k in ('targetpw', 'rootpw', 'runaspw')) else 'own'


def _sudo_ways(root, entries, defaults, name, account, gids, groups, gaps, shared=()):
    """(one account's ways to root by sudo, every command it may run as root with its judgement). `name` 'ALL' stands
    for every account. What a rule for everyone gives is listed there (`shared`), and not again for an account that
    gets the same from it."""
    default = next((o['runas_default'] for b, o in reversed(defaults) if 'runas_default' in o and
                    (b is None or _who_matches(b, name, account['uid'], gids, groups, set())[0])), 'root')
    mine = []
    for entry in entries:
        matched, everyone = _who_matches(entry['users'], name, account['uid'], gids, groups, gaps)
        if matched:
            as_root, as_groups = _as_root(entry['spec'], default)
            if as_root or as_groups:
                mine.append(dict(entry, everyone=everyone, groups=[] if as_root else as_groups))
    ways, seen = [], {}
    shared = {(w['allows'], w['judgement'], w['password']) for w in shared}
    for index, first in enumerate(mine):
        entry, command, later = first, first['command'], mine[index + 1:]
        if entry['no'] or command in seen:
            continue
        decided = [e for e in later if _covers(e['command'], command)]
        if decided:                     # sudo goes by the last one that fits: that one is listed, or takes this back
            if decided[-1]['no'] or decided[-1]['command'] != command:
                continue
            entry = decided[-1]
            later = mine[mine.index(entry) + 1:]
        judgement, why, safer = _judge_command(root, command, account, gids, entry['options'].get('noexec') is True)
        if judgement is None:
            continue
        if why == NOT_FOLLOWED:
            gaps.add(f'a sudo rule is a regular expression this check cannot follow: {command}')
        password = _password(entry['options'], defaults, name, account['uid'], gids, groups)
        if judgement == 'full' and any(e['no'] for e in later):
            judgement = 'full_with_exceptions'
        if password == 'root':
            judgement, why, safer = ('needs_root_password' if judgement.startswith('full') else 'command'), None, None
        if entry['groups']:
            why = f'it runs with the group {entry["groups"][0]}, which is as good as root'
            judgement = 'shell' if judgement in ('full', 'full_with_exceptions') else judgement
        seen[command] = judgement
        if entry['everyone'] and name != 'ALL' and (command, judgement, password) in shared:
            continue
        way = dict(id=f'sudo:{name}:{command}', account=name, by='sudo', allows=command, judgement=judgement,
                   password=password, place=entry['place'])
        if why:
            way['why'] = why
        if safer:
            way['safer'] = safer
        ways.append(way)
    return ways, seen


def _hosts(root):
    if os.path.realpath(root) == '/':
        name = os.uname().nodename
    else:
        try:
            name = (_text(root, '/etc/hostname') or '').strip()
        except OSError:
            name = ''
    return {n for n in (name, name.split('.')[0]) if n}


# ---------------------------------------------------------------- every way, and the check

def ways(root='/', *, convert=None):
    """(ways to root, accounts with an empty password, accounts, gaps)."""
    gaps, found = [], []
    try:
        people = accounts(root)
    except OSError as exc:
        raise AccessError(f'/etc/passwd cannot be read: {exc.strerror}') from None
    if not people:
        raise AccessError('/etc/passwd names no account, so nothing can be said')
    if len(people) > MAX_ACCOUNTS:
        gaps.append(f'only the first {MAX_ACCOUNTS} of {len(people)} accounts were judged')
        people = dict(list(people.items())[:MAX_ACCOUNTS])
    _directory_gap(root, gaps)
    for name, account in people.items():
        if account['uid'] == 0 and name != 'root':
            found.append(dict(id=f'uid0:{name}', account=name, by='account', allows='ALL', judgement='full',
                              why='its user number is 0, so it is root', place='/etc/passwd'))
    others = {name: account for name, account in people.items() if account['uid'] != 0}
    members = _memberships(root, others)

    rules = next((p for p in SUDOERS if os.path.lexists(Path(root, p.lstrip('/')))), None)
    if os.path.lexists(Path(root, 'etc/sudoers-rs')):
        gaps.append('/etc/sudoers-rs is there: where sudo is sudo-rs it goes by that file, which is not read')
    if rules is not None:
        try:
            _text(root, rules)
            value = (convert or _convert)(Path(root, rules.lstrip('/')))
        except AccessError as exc:
            gaps.append(f'what sudo allows is not known: {exc}')
        except OSError as exc:
            gaps.append(f'what sudo allows is not known: {rules} cannot be read ({exc.strerror}); run as root')
        else:
            more = set()
            entries = _sudo_entries(value, _rule_lines(root, rules), _hosts(root), more)
            defaults = _defaults(value, more)
            nobody = dict(uid=None, gid=None)
            shared, _ = _sudo_ways(root, entries, defaults, 'ALL', nobody, frozenset(), frozenset(), more)
            missing = {way['allows']: [] for way in shared}
            for name, account in others.items():
                gids, groups = members[name]
                own, may = _sudo_ways(root, entries, defaults, name, account, gids, groups, more, shared)
                found += own
                account['all_of_root'] = 'full' in may.values()
                for command in missing.keys() - may.keys():
                    missing[command].append(name)
            for way in shared:
                if missing[way['allows']]:
                    way['except'] = sorted(missing[way['allows']])
            found += shared
            named = {str(u['username']) for e in entries for u in e['users'] if 'username' in u and not u.get('negated')}
            unknown = sorted(named - set(people) - {'ALL'})
            if unknown:
                more.add(f'sudo rules name accounts that are not in /etc/passwd: {", ".join(unknown[:5])}')
            gaps += sorted(more)

    access, more = _socket_access(root)
    gaps += more
    writable = {}
    for path, who in access.items():
        for group in who['groups']:
            writable.setdefault(group, path)
        for name in who['users']:
            found.append(dict(id=f'socket:{name}:{path}', account=name, by='socket', allows=path, judgement='full',
                              why=f'an access list lets it write {path}, and it {RUNTIME_WHY}', place=path))
    for path in _open_sockets(root):
        found.append(dict(id=f'socket:ALL:{path}', account='ALL', by='socket', allows=path, judgement='full',
                          why=f'its mode lets every account write it, and it {RUNTIME_WHY}', place=path))
    grouped, _ = _group_members(root, also=(*writable, 'disk'))
    for group, names in grouped.items():
        for name in names:
            if name in others:
                why = GROUP_WHY.get(group, RUNTIME_WHY)
                found.append(dict(id=f'group:{name}:{group}', account=name, by='group', allows=group, judgement='full',
                                  why=f'a member {why}', place='/etc/group'))
    empty = _accounts_open_to_all(root, people, gaps)
    for way in found:
        account = people.get(way['account'])
        way['can_sign_in'] = bool(account and _can_sign_in(account)) or way['account'] == 'ALL'
    found.sort(key=lambda w: (w['account'] != 'ALL', w['account'], w['by'], w['id']))
    if len(found) > MAX_WAYS:
        gaps.append(f'only the first {MAX_WAYS} of {len(found)} ways to root are listed')
        found = found[:MAX_WAYS]
    return found, empty, people, gaps


def _memberships(root, people):
    """{account: (group numbers, group names)} for every local group, each account's own group included."""
    numbers = _ids(root)[1]
    grouped, _ = _group_members(root, also=tuple(numbers.values()))
    by_name = {name: number for number, name in numbers.items()}
    found = {name: ({account['gid']}, set()) for name, account in people.items()}
    for group, names in grouped.items():
        for name in names:
            if name in found:
                found[name][1].add(group)
                if group in by_name:
                    found[name][0].add(by_name[group])
    return {name: (frozenset(gids), frozenset(groups)) for name, (gids, groups) in found.items()}


def _digest(way):
    """What was accepted: the same way with another judgement or password is not the same thing."""
    kept = [way.get(key) for key in ('id', 'judgement', 'password', 'why')]
    kept += [way['except']] if 'except' in way else []
    return hashlib.sha256(json.dumps(kept).encode('utf-8', 'surrogatepass')).hexdigest()[:32]


def _empty_way(name):
    return dict(id=f'empty-password:{name}', account=name, judgement='empty')


def intended(path=None, *, schema=INTENDED_SCHEMA):
    """{id: digest} of what the owner marked as intended. A file another account could have written is refused."""
    target = Path(path or DEFAULT_INTENDED).expanduser()
    try:
        fd = os.open(target, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        return {}
    except OSError as exc:
        raise AccessError(f'{target} cannot be opened: {exc.strerror}') from None
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022:
            raise AccessError(f'{target} can be changed by another account: refusing to trust it')
        data = stream.read(MAX_FILE + 1)
    try:
        value = json.loads(data)
        kept = value['intended']
        if value['schema'] != schema or type(kept) is not dict or len(kept) > MAX_INTENDED or \
                not all(type(v) is str for v in kept.values()):
            raise ValueError
    except (ValueError, KeyError, TypeError, RecursionError):
        raise AccessError(f'{target} is not a list of what you marked as intended') from None
    return kept


def intend(ident, root='/', *, path=None, convert=None):
    """Mark one way to root, as `access check` names it, as intended."""
    found, empty, _, _ = ways(root, convert=convert)
    match = next((w for w in (*found, *map(_empty_way, empty)) if w['id'] == ident), None)
    if match is None:
        raise AccessError(f'{ident!r} is not a way to root here now; `megalodon access check` lists them by id')
    return keep_intended(ident, _digest(match), path)


def keep_intended(ident, digest, path=None, *, schema=INTENDED_SCHEMA):
    """Add one mark to the owner's list, whole or not at all."""
    kept = dict(intended(path, schema=schema), **{ident: digest})
    if len(kept) > MAX_INTENDED:
        raise AccessError(f'more than {MAX_INTENDED} things marked as intended')
    target = Path(path or DEFAULT_INTENDED).expanduser()
    target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    handle, temporary = tempfile.mkstemp(prefix='.intended-', dir=target.parent)
    try:
        with os.fdopen(handle, 'w', encoding='utf-8') as stream:
            json.dump(dict(schema=schema, intended=kept), stream, indent=2, sort_keys=True)
            stream.write('\n')
        os.chmod(temporary, 0o600)
        os.replace(temporary, target)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise
    return dict(schema=schema, action='allow', intended=sorted(kept), file=str(target))


def _finding(rule, ident, account, detail, **extra):
    severity, techniques, summary = RULES[rule]
    return dict(rule_id=rule, severity=severity, techniques=list(techniques), summary=summary, detail=detail,
                subject=ident, account=account, allow_as=ident, **extra)


def _who(way):
    if way['account'] != 'ALL':
        return way['account']
    out = way.get('except', [])
    rest = f' and {len(out) - 3} more' if len(out) > 3 else ''
    return f'Every account except {", ".join(out[:3])}{rest}' if out else 'Every account'


def check(root='/', *, intended_file=None, convert=None):
    """Every way to root here, and the ones to look at first. Nothing is changed."""
    found, empty, people, gaps = ways(root, convert=convert)
    try:
        kept = intended(intended_file)
    except AccessError as exc:
        kept = {}
        gaps.append(str(exc))
    findings = []
    # An account that has all of root already gains nothing from a narrow rule.
    whole = {name for name, account in people.items() if account['uid'] == 0 or account.get('all_of_root')}
    for way in found:
        way['intended'] = kept.get(way['id']) == _digest(way)
        if way['intended']:
            continue
        says = f'{_who(way)} may run `{way["allows"]}` as root' if way['by'] == 'sudo' else \
            f'{_who(way)} is as good as root through {way["by"]} {way["allows"]}'
        says += f' ({way["place"]}): {JUDGEMENTS[way["judgement"]]}'
        says += f'. {way["why"]}' if way.get('why') else ''
        if way.get('safer'):
            says += f'. `{way["safer"]}` edits the file without opening a root shell'
        gains = way['account'] not in whole if way['account'] != 'ALL' else people.keys() - whole - set(way.get('except', ()))
        place = dict(place=way['place'], judgement=way['judgement'])
        if way['judgement'] in ('shell', 'changeable', 'edits_root', 'full_with_exceptions') and gains:
            findings.append(_finding('ROOT_BY_NARROW_RULE', way['id'], way['account'], says, **place))
        elif way['id'] in kept:
            findings.append(_finding('INTENDED_ACCESS_CHANGED', way['id'], way['account'], says, **place))
    for name in empty:
        way = _empty_way(name)
        if kept.get(way['id']) != _digest(way):
            shell = '' if _can_sign_in(people[name]) else ', though its shell lets nobody in'
            findings.append(_finding('EMPTY_PASSWORD', way['id'], name, f'{name} has an empty password{shell}',
                                     place='/etc/shadow'))
    findings.sort(key=lambda f: (_RANK.index(f['severity']), f['rule_id'], f['subject']))
    return dict(schema=SCHEMA, action='check', checked_at=_now(), findings=findings, ways=found,
                open_to_all=sorted(empty),
                to_review=sum(not w['intended'] for w in found), accounts=len(people), gaps=gaps, action_authority='none',
                note='A way to root that is listed is not a fault: most are meant to be there. `command` means a command '
                     'was not judged, not that it is safe. `megalodon access allow ID` marks one you intend. Flaws in '
                     'the programs themselves are not covered. Nothing was changed.')
