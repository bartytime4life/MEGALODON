"""Hardening drift: protections that get weaker, and quiet ways back to root.

The hardening review reads the machine's protections once. Attackers who get in
lower them so they can stay: they turn ptrace back on, allow root over SSH, or
leave a back door that no account or service shows (ATT&CK T1685, T1548, T1574).
`megalodon hardening` records the protections and reports what gets weaker:

* every hardening review check (kernel parameters, the SSH daemon, automatic
  updates and exposed listeners) that goes from passing to failing;
* file capabilities, a root back door that the setuid checks miss:
  `cap_setuid` on a copy of Python lets anyone who runs it become root;
* folders on root's command search path, and the programs in them, that an
  ordinary account can write to: whatever it plants there, root later runs.

Read-only: settings, file attributes and permissions are only read.
"""
from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import stat
import struct
import tempfile
import time

from . import posix_acl
from .container_watch import CAPS
from .process_network import TEMPORARY, _program_kind

SCHEMA = 'megalodon-hardening-drift-v1'
REPORT_SCHEMA = 'megalodon-hardening-drift-report-v1'
DEFAULT_MANIFEST = '~/.config/megalodon/hardening.json'
MAX_MANIFEST_BYTES = 16 * 1024 * 1024
MAX_FILES = 2_000_000
# Searched first, so a cut falls on bulk data in homes, not on the folders programs are run from.
FIRST = ('usr', 'bin', 'sbin', 'lib', 'lib64', 'lib32', 'libx32', 'opt', 'etc', 'tmp', 'var', 'dev', 'root', 'srv')
MAX_SECONDS = 120
RANK = ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')
ORDER = {'pass': 0, 'review': 1, 'fail': 2}
# How bad each check getting worse is; the rest are MEDIUM.
HIGH_CHECKS = frozenset({'aslr', 'kptr_restrict', 'ptrace_scope', 'protected_symlinks', 'protected_hardlinks',
                         'suid_dumpable', 'ssh_root_login', 'ssh_password_auth', 'ssh_empty_passwords'})
# The command search path root's sessions, sudo and services use when nothing else is set.
DEFAULT_PATH = '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'
# Any one of these on a file is a way to root.
ROOT_CAPS = frozenset({'CHOWN', 'DAC_OVERRIDE', 'DAC_READ_SEARCH', 'FOWNER', 'SETGID', 'SETUID', 'SYS_MODULE',
                       'SYS_RAWIO', 'SYS_PTRACE', 'SYS_ADMIN', 'SETFCAP', 'BPF'})
# Not walked: kernel views, other machines' files and container image layers.
SKIP = ('/proc', '/sys', '/run', '/var/lib/docker', '/var/lib/containers', '/var/lib/containerd',
        '/snap', '/var/lib/snapd/snaps')
# Overlay is local too: it is how containers and live systems mount their root.
LOCAL = frozenset({'overlay', 'ext2', 'ext3', 'ext4', 'xfs', 'btrfs', 'f2fs', 'jfs', 'reiserfs', 'zfs', 'bcachefs',
                   'tmpfs',
                   'vfat', 'exfat', 'ntfs', 'ntfs3'})
# The kernel's own views: they hold no files with capabilities, and leaving them out is no gap.
KERNEL = frozenset({'proc', 'sysfs', 'devtmpfs', 'devpts', 'cgroup', 'cgroup2', 'mqueue', 'securityfs', 'debugfs',
                    'tracefs', 'configfs', 'bpf', 'pstore', 'hugetlbfs', 'efivarfs', 'fusectl', 'binfmt_misc',
                    'nsfs', 'rpc_pipefs'})

RULES = {
    'FILE_CAPABILITY_BACKDOOR': ('CRITICAL', ['T1548'],
                                 'A shell, script interpreter or program in a temporary or home folder holds a file '
                                 'capability that leads to root: anyone who runs it becomes root.'),
    'PROGRAM_WRITABLE': ('HIGH', ['T1574'], 'A program on root\'s command search path can be changed by an '
                                                'ordinary account.'),
    'PATH_FOLDER_WRITABLE': ('HIGH', ['T1574.007'], 'A folder on root\'s command search path, or one above it, can be '
                                                    'written by an ordinary account: what it plants there, root runs.'),
    'PATH_HAS_RELATIVE_ENTRY': ('HIGH', ['T1574.007'], 'Root\'s command search path has an empty or relative entry, '
                                                       'so root runs programs from whatever folder it is in.'),
    'FILE_CAPABILITY_ADDED': ('HIGH', ['T1548'], 'A program gained a file capability that leads to root.'),
    'HARDENING_WEAKENED': ('HIGH', ['T1685'], 'A protection the hardening review checks got weaker.'),
    'HARDENING_EVIDENCE_GAP': ('MEDIUM', [], 'A protection observation is incomplete or not comparable.'),
    'FILE_CAPABILITY_CHANGED': ('MEDIUM', ['T1548'], 'A program gained or changed a file capability.'),
}


class HardeningError(ValueError):
    pass


def _now():
    return datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


# ------------------------------------------------------------------ file capabilities

# The security.capability revisions the kernel reads, and the size each must be exactly.
CAP_REVISIONS = {0x01000000: 12, 0x02000000: 20, 0x03000000: 24}


def capabilities(raw):
    """Capability names a security.capability value grants, '+e' when effective; None if it grants none here.

    Read as the kernel reads it (get_vfs_caps_from_disk): revision 1, 2 or 3, each exactly its size, or it is no
    capability at all. A revision 3 value whose root ID is not 0 belongs to a user namespace whose root that ID is,
    such as a rootless container's: the kernel gives it to no program run outside that namespace."""
    if len(raw) < 4:
        return None
    magic = struct.unpack_from('<I', raw, 0)[0]
    version = magic & 0xFF000000
    if CAP_REVISIONS.get(version) != len(raw):
        return None
    if version == 0x03000000 and struct.unpack_from('<I', raw, 20)[0] != 0:
        return None
    low = struct.unpack_from('<I', raw, 4)[0]
    high = struct.unpack_from('<I', raw, 12)[0] if version != 0x01000000 else 0
    permitted = low | high << 32
    names = [CAPS[i] if i < len(CAPS) else str(i) for i in range(64) if permitted >> i & 1]
    return sorted(names), bool(magic & 1)


def _mounts(root):
    """{mountpoint: fstype} from the host's mount table. The kernel writes a space, a tab, a newline and a backslash
    in a mount point as an octal escape (\\040, \\011, \\012, \\134): each is read back, or a network or FUSE
    mount at such a name would be walked as if local, and a kernel view there walked at all. Each line ends at a
    line feed alone: any other character, a carriage return or a Unicode line separator, is part of its path."""
    found = {}
    try:
        text = Path(root, 'proc/self/mountinfo').read_bytes().decode('utf-8', 'replace')
    except OSError:
        return found
    for line in text.split('\n'):
        fields = line.split(' ')
        if '-' in fields and len(fields) > fields.index('-') + 1:
            point = re.sub(r'\\([0-7]{3})', lambda match: chr(int(match[1], 8)), fields[4])
            found[point] = fields[fields.index('-') + 1]
    return found


def file_capabilities(root='/', *, budget=MAX_SECONDS):
    """{path: {caps, effective}} for every file with a capability on the local filesystems, and gaps."""
    found, gaps, seen = {}, [], 0
    real = os.path.realpath(root)
    # The root file system is always searched, whatever it is; other network and FUSE mounts are not.
    mounts = _mounts(root)
    remote = {point for point, kind in mounts.items() if kind not in LOCAL | KERNEL and point != '/'}
    # Wherever the kernel's views are mounted (a host's /proc seen from a container), they are left out unwalked.
    kernel = {point for point, kind in mounts.items() if kind in KERNEL and point != '/'}
    skipped = set()
    started = time.monotonic()
    stack = [real]
    while stack:
        folder = stack.pop()
        shown = '/' + os.path.relpath(folder, real).lstrip('.').lstrip('/')
        if shown == '/dev':
            stack.append(os.path.join(folder, 'shm'))      # of /dev, only shared memory holds files
            continue
        if shown in kernel or any(shown == s or shown.startswith(s + '/') for s in SKIP):
            continue                # never searched, by design: not a gap
        if shown in remote:
            skipped.add(shown)
            continue
        try:
            entries = list(os.scandir(folder))
        except OSError:
            continue
        if folder == real:
            # The last pushed is searched first, and each folder to its end before the next.
            entries.sort(key=lambda entry: FIRST.index(entry.name) if entry.name in FIRST else len(FIRST),
                         reverse=True)
        for entry in entries:
            seen += 1
            if seen > MAX_FILES or time.monotonic() - started > budget:
                gaps.append(f'only part of the file system was searched for file capabilities '
                            f'({seen - 1} files in {int(time.monotonic() - started)} s)')
                return found, gaps
            try:
                if entry.is_dir(follow_symlinks=False):
                    stack.append(entry.path)
                    continue
                if not entry.is_file(follow_symlinks=False):
                    continue
                raw = os.getxattr(entry.path, 'security.capability', follow_symlinks=False)
            except OSError:
                continue
            decoded = capabilities(raw)
            if decoded:
                path = '/' + os.path.relpath(entry.path, real)
                found[path] = dict(caps=decoded[0], effective=decoded[1])
    if skipped:
        gaps.append(f'{len(skipped)} network or FUSE mount{"s were" if len(skipped) > 1 else " was"} not searched '
                    'for file capabilities: '
                    + ', '.join(sorted(skipped)[:8]))
    return found, gaps


def _backdoor(path, caps):
    if not ROOT_CAPS & set(caps):
        return False
    return (_program_kind(path, '') is not None or path.startswith(TEMPORARY) or path.startswith('/home/')
            or path.startswith('/root/'))


# ------------------------------------------------------------------ the command search path

def _pam_env_lines(text):
    """The lines pam_env 1.5.3 puts together from text, as its `_assemble_line` does: a line that is blank or opens
    with `#` (after spaces) is passed over, even inside a continued line; a `#` anywhere else cuts the line there and
    ends it; a `\\` last (before spaces) joins the next line on; and it stops reading at a NUL that is not in the last
    line, or at the end of the file inside a continued line."""
    lines, joined = [], None
    physical = text.split('\n')
    if physical[-1] == '':
        physical.pop()
    for number, got in enumerate(physical):
        if '\0' in got and (got.startswith('\0') or number < len(physical) - 1 or text.endswith('\n')):
            return lines
        read = got.split('\0', 1)[0]
        content = read.lstrip(' \t')
        if not content or content.startswith('#'):
            continue
        line = (joined or '') + read
        if '#' in content:
            lines.append(line[:len(line) - len(content) + content.index('#')])
            joined = None
            continue
        ending = content.rstrip(' \t')
        if ending.endswith('\\'):
            joined = line[:len(line) - len(content) + len(ending) - 1]
        else:
            lines.append(line)
            joined = None
    return lines


def _pam_env_paths(text):
    """The PATH values /etc/environment sets, read as pam_env 1.5.3 reads them: lines put together as
    `_pam_env_lines` says, an `export ` before the name, no space before the `=`, and a quote opening the value
    dropped with a quote closing it."""
    found = []
    for line in _pam_env_lines(text):
        name, equals, value = line.lstrip(' \t').removeprefix('export ').partition('=')
        if name == 'PATH' and equals:
            if value[:1] in ('"', "'"):
                value = value[1:-1] if len(value) > 1 and value[-1] in ('"', "'") else value[1:]
            found.append(value)
    return found

_C_SPACE = ' \t\n\v\f\r'           # what C's isspace takes as a space


def _login_defs_path(text):
    """The PATH su gives root from /etc/login.defs, read as util-linux 2.39's su reads it: `ENV_SUPATH`, or else
    `ENV_ROOTPATH`; names in any case, ending at a space or `=`; `#` starting a comment anywhere; quotes and spaces
    around the value dropped, then a leading `PATH=` and a quote after it; the last line of a name winning. su reads
    a line with fgets, so only \\n ends one, and a space is C's isspace: a \\r, form feed or \\x1c inside a line
    stays in it."""
    settings = {}
    for raw in text.split('\n'):
        if raw.startswith('#'):
            continue
        match = re.match(r'([^ \t\n\v\f\r=]+)[ \t\n\v\f\r="]*(.*)', raw.split('#', 1)[0].lstrip(_C_SPACE))
        if match:
            settings[match.group(1).upper()] = match.group(2).rstrip(_C_SPACE + '"')
    for name in ('ENV_SUPATH', 'ENV_ROOTPATH'):
        value = settings.get(name)
        if value is not None:
            if value.startswith('PATH') and value.partition('=')[2]:
                value = value.partition('=')[2].removeprefix('"')
            return [(f'/etc/login.defs {name}', value)]
    return []


def _paths(root):
    """[(where it is set, PATH value)] for root's sessions, sudo and services."""
    found = [('default', DEFAULT_PATH)]

    def read(path):
        try:
            # The bytes as they are: text mode would turn a \r into a \n before a unit's lines are split.
            return Path(root, path.lstrip('/')).read_bytes().decode('utf-8', 'replace')
        except OSError:
            return ''
    found += [('/etc/environment', value) for value in _pam_env_paths(read('/etc/environment'))]
    found += _login_defs_path(read('/etc/login.defs'))
    sudoers = ['/etc/sudoers']
    # What it includes, in sudo's order; /etc/sudoers.d is read even when /etc/sudoers cannot be, as before.
    for name in _sudoers_files(root, read)[1:] + _sudoers_folder(root, '/etc/sudoers.d'):
        if name not in sudoers:
            sudoers.append(name)
    for name in sudoers:
        found += [(f'{name} secure_path', value) for value in _secure_paths(read(name))]
    found += _shell_paths(read)
    found += _cron_paths(root, read)
    found += _service_paths(root, read)
    return found


# sudo's include lines: `@include` and `@includedir` may be indented, `#include` and `#includedir` start the line
# (indented, they are comments). The path is quoted, or runs to white space that no `\` escapes. Either way sudo
# drops each `\` and keeps the character after it: `@include /etc/sudoers\ local` and `x\y` read `x y` and `xy`.
_SUDO_INCLUDE = re.compile(r'(?:#|[ \t]*@)include(dir)?[ \t]+(?:"((?:[^"\\\n]|\\.)*)"|((?:[^\s"\\]|\\.)+))')
MAX_SUDOERS_DEPTH = 128     # sudo's own limit


def _sudoers_folder(root, folder):
    """The files of an includedir folder that sudo reads, in its order: names with a dot or ending in `~` (a `.bak`,
    `.dpkg-old` or editor copy) are skipped."""
    try:
        names = os.listdir(Path(root, folder.lstrip('/')))
    except OSError:
        return []
    return sorted(folder.rstrip('/') + '/' + n for n in names if '.' not in n and not n.endswith('~'))[:64]


def _host_name(root):
    if os.path.realpath(root) == '/':
        import socket
        return socket.gethostname().split('.')[0]
    try:
        return Path(root, 'etc/hostname').read_text('utf-8', 'replace').split()[0].split('.')[0]
    except (OSError, IndexError):
        return None


def _sudoers_files(root, read, path='/etc/sudoers', depth=0, seen=None):
    """The sudoers files sudo reads, in its order: each file with what it includes in place. An included path that
    is not absolute is from the including file's folder, and `%h` is this machine's short host name."""
    seen = [] if seen is None else seen
    # Each file once: that ends a loop. sudo sets no limit on how many files there are, so neither does this.
    if path in seen:
        return seen
    seen.append(path)
    if depth >= MAX_SUDOERS_DEPTH:
        return seen
    for line in read(path).splitlines():
        match = _SUDO_INCLUDE.match(line)
        if not match:
            continue
        target = re.sub(r'\\(.)', r'\1', match.group(2) if match.group(2) is not None else match.group(3))
        if '%h' in target:
            host = _host_name(root)
            if host is None:
                continue
            target = target.replace('%h', host)
        target = os.path.normpath(os.path.join(os.path.dirname(path), target))
        for each in _sudoers_folder(root, target) if match.group(1) else [target]:
            _sudoers_files(root, read, each, depth + 1, seen)
    return seen


# A Defaults line, for everyone or bound to users, hosts, commands or run-as users (`Defaults:%admin`), and its options.
_SUDO_DEFAULTS = re.compile(r'Defaults(?:([:@!>])\s*([^\s,]+(?:\s*,\s*[^\s,]+)*))?\s+(.*)', re.S)
# A run-as name that can only be another account: a plain user name other than root, or a #uid other than 0. Groups,
# aliases (upper case), ALL and negations may include root.
_NOT_ROOT_RUNAS = re.compile(r'(?!root$)[a-z_][a-z0-9_.-]*\$?|#(?!0+$)[0-9]+')


def _not_for_root(binding, names):
    """Whether a Defaults line bound to these run-as users (`Defaults>nobody`) cannot apply to commands run as root:
    sudo applies it only when running as one of them, as `sudo env` shows."""
    return binding == '>' and all(_NOT_ROOT_RUNAS.fullmatch(n.strip()) for n in names.split(','))


def _secure_paths(text):
    """The `secure_path` values a sudoers file's Defaults lines set for root, read as sudo 1.9.15's cvtsudoers reads
    them: a line continued with `\\`, options split at commas, `#` starting a comment outside quotes, and `\\`
    escaping. A line bound only to run-as users other than root (`Defaults>nobody`) is left out."""
    found = []
    for line in re.sub(r'\\\n', ' ', text).splitlines():
        match = _SUDO_DEFAULTS.match(line.strip())
        if not match or _not_for_root(match.group(1), match.group(2) or ''):
            continue
        options, current, quoted, escaped = [], '', False, False
        for char in match.group(3):
            if escaped:
                current, escaped = current + char, False
            elif char == '\\':
                current, escaped = current + char, True
            elif char == '"':
                current, quoted = current + char, not quoted
            elif char == '#' and not quoted:
                break
            elif char == ',' and not quoted:
                options, current = [*options, current], ''
            else:
                current += char
        for option in [*options, current]:
            name, equals, value = option.partition('=')
            if equals and name.strip() == 'secure_path':
                value = value.strip()
                if len(value) >= 2 and value[0] == value[-1] == '"':
                    value = value[1:-1]
                found.append(re.sub(r'\\(.)', r'\1', value))
    return found


ROOT_SHELL_FILES = ('/root/.profile', '/root/.bash_profile', '/root/.bash_login', '/root/.bashrc', '/root/.zshenv',
                    '/root/.zprofile', '/root/.zshrc')
# The builtins that set a variable from an assignment word, and the words that may come before a command.
_DECLARE = ('export', 'declare', 'typeset', 'readonly')
_SHELL_KEYWORDS = ('{', '}', '!', 'then', 'do', 'else', 'elif', 'if', 'while', 'until')
_ASSIGNMENT = re.compile(r'[A-Za-z_][A-Za-z0-9_]*(?:\[[^]]*\])?\+?=')
_PATH_ASSIGNMENT = re.compile(r'PATH(\+?)=(.*)', re.S)
UNIT_FOLDERS = ('/etc/systemd/system', '/run/systemd/system', '/usr/local/lib/systemd/system', '/usr/lib/systemd/system',
                '/lib/systemd/system')
MAX_UNITS = 4096
# Yes and no as systemd reads them (parse_boolean), in any case.
SYSTEMD_BOOLEANS = dict.fromkeys(('1', 'yes', 'y', 'true', 't', 'on'), True) | dict.fromkeys(
    ('0', 'no', 'n', 'false', 'f', 'off'), False)


def _shell_paths(read):
    """PATH as root's own login and shell files set it. `$HOME` and `~` are /root, and `$PATH` is the path it
    extends, already read. A part built from any other variable or a command is unknown and left out."""
    found = []
    for name in ROOT_SHELL_FILES:
        for value in _shell_path_values(read(name)):
            parts = []
            for raw_part in value.split(':'):
                part = re.sub(r'^~(?=/|$)', '/root', raw_part.replace('${HOME}', '/root').replace('$HOME', '/root'))
                if '$' in part or '`' in part:
                    continue            # $PATH is the path already read; any other variable is unknown
                parts.append(part)
            if parts:
                found.append((f'{name} PATH', ':'.join(parts)))
    return found



_CR = '\udcff'


def _shell_path_values(text):
    """The values a shell file gives PATH, as bash reads its commands: `PATH=` or `PATH+=` (after $PATH) as the only
    words of any command on a line (`[ -d ~/bin ] && PATH=~/bin:$PATH`), or among the assignments export, declare,
    typeset or readonly make (`export LANG=C PATH=/opt/bin:$PATH`). Assignments before a command word set PATH for
    that command alone. A value a command builds is not known."""
    from .persistence_watch import _tokens
    values = []
    for line in _shell_lines(text):
        segment = []
        # bash splits words at spaces and tabs only; shlex also splits at a \r, which bash keeps in its word. A
        # lone surrogate, which no decoded file holds, stands in for each \r while the line is split.
        words = [word.replace(_CR, '\r') for word in _tokens(line.replace('\r', _CR))]
        for token in words + [';']:
            if token and set(token) <= set(';&|()<>`'):
                values += _segment_paths(segment)
                segment = []
            else:
                segment.append(token)
    return values


def _shell_lines(text):
    """The command lines of a shell file as bash reads them. A backslash before a newline joins the lines, except in
    single quotes or a comment; a newline in quotes stays in its line; a comment, from a `#` that begins a word
    outside quotes, is dropped; `$'...'` is decoded as bash decodes it; and a command substitution, `$(...)` or
    `...` in backticks, stays in its word as the unknown value `$_`. Text left in an open quote or substitution at
    the end is not run (bash stops there)."""
    lines, line, quote, at = [], [], '', 0
    while at < len(text):
        char = text[at]
        if quote == "'":
            line.append(char)
            quote = '' if char == "'" else quote
        elif char == '\\' and text[at + 1:at + 2] == '\n':
            at += 1                     # a continued line
        elif char == '\\':
            line.append(text[at:at + 2])
            at += 1
        elif char == '`' or text.startswith('$(', at):
            end = _substitution_end(text, at)
            if end is None:
                return lines
            line.append('$_')
            at = end
            continue
        elif quote:
            line.append(char)
            quote = '' if char == quote else quote
        elif char == "'" and line[-1:] == ['$']:
            if (read := _ansi_c(text, at + 1)) is None:
                return lines
            value, at = read
            line[-1] = "'" + value.replace("'", "'\\''") + "'"
            continue
        elif char in '"\'':
            line.append(char)
            quote = char
        elif char == '#' and (not line or line[-1] in (' ', '\t', ';', '&', '|', '(', ')', '<', '>')):
            at = text.find('\n', at)
            at = len(text) if at < 0 else at
            continue
        elif char == '\n':
            lines.append(''.join(line))
            line = []
        else:
            line.append(char)
        at += 1
    if not quote:
        lines.append(''.join(line))
    return lines


_ANSI_C = {'a': '\a', 'b': '\b', 'e': '\x1b', 'E': '\x1b', 'f': '\f', 'n': '\n', 'r': '\r', 't': '\t', 'v': '\v',
           '\\': '\\', "'": "'", '"': '"', '?': '?'}


def _ansi_c(text, at):
    """The text of a `$'...'` string whose body starts at `at`, as bash decodes its backslash escapes, and the index
    after its closing quote; None when it is not closed."""
    out = []
    while at < len(text):
        char = text[at]
        if char == "'":
            return ''.join(out), at + 1
        if char != '\\' or at + 1 >= len(text):
            out.append(char)
            at += 1
            continue
        kind = text[at + 1]
        number = (re.compile(r'[0-7]{1,3}').match(text, at + 1) if kind in '01234567' else
                  re.compile({'x': r'[0-9a-fA-F]{1,2}', 'u': r'[0-9a-fA-F]{1,4}', 'U': r'[0-9a-fA-F]{1,8}'}[kind])
                  .match(text, at + 2) if kind in 'xuU' else None)
        if number:
            code = int(number.group(), 8 if kind in '01234567' else 16)
            out.append(chr(code) if code < 0x110000 else '')
            at = number.end()
        elif kind == 'c' and at + 2 < len(text):
            out.append(chr(ord(text[at + 2]) & 0x1f))
            at += 3
        else:
            out.append(_ANSI_C.get(kind, '\\' + kind))
            at += 2
    return None


def _substitution_end(text, at):
    """Where the command substitution starting at `at` ends (the index after it), or None when it is not closed."""
    if text[at] == '`':
        while (at := at + 1) < len(text):
            if text[at] == '\\':
                at += 1
            elif text[at] == '`':
                return at + 1
        return None
    depth, quote, at = 0, '', at + 1
    while at < len(text):
        char = text[at]
        if quote == "'":
            quote = '' if char == "'" else quote
        elif char == '\\':
            at += 1
        elif quote:
            quote = '' if char == quote else quote
        elif char in '"\'':
            quote = char
        elif char == '(':
            depth += 1
        elif char == ')':
            depth -= 1
            if not depth:
                return at + 1
        at += 1
    return None


def _segment_paths(words):
    """The PATH values one simple command's words set in the shell itself."""
    while words and words[0] in _SHELL_KEYWORDS:
        words = words[1:]
    if words and words[0] in _DECLARE:
        words = [word for word in words[1:] if not word.startswith(('-', '+'))]
    elif not all(_ASSIGNMENT.match(word) for word in words):
        return []
    return [('$PATH' if match[1] else '') + match[2] for match in map(_PATH_ASSIGNMENT.fullmatch, words) if match]

# A crontab's setting line as cron's load_env reads it (Debian's cron 3.0pl1): the name to a blank or `=`, or in
# quotes without a `=`; blanks around the `=`; the value in quotes, with only blanks after them, or the rest of the
# line, not empty. No escapes. Blanks at the end of the value are dropped, inside the quotes too.
_CRON_BLANK = ' \t\n\v\f\r'
_CRON_SETTING = re.compile(
    rf'[{_CRON_BLANK}]*(?:(?P<q>["\'])(?P<quoted_name>(?:(?!(?P=q))[^=])*)(?P=q)|(?!["\'])(?P<name>[^{_CRON_BLANK}=]+))'
    rf'[{_CRON_BLANK}]*=[{_CRON_BLANK}]*'
    rf'(?:(?P<v>["\'])(?P<quoted_value>(?:(?!(?P=v)).)*)(?P=v)[{_CRON_BLANK}]*|(?P<value>[^{_CRON_BLANK}"\'].*))', re.S)


def _cron_setting(line):
    """(name, value) of a crontab line that sets a variable, as cron reads it, or None: cron takes any other line
    for a job."""
    match = _CRON_SETTING.fullmatch(line)
    if match is None:
        return None
    value = match['value'] if match['quoted_value'] is None else match['quoted_value']
    return match['name'] if match['quoted_name'] is None else match['quoted_name'], value.rstrip(_CRON_BLANK)


def _cron_paths(root, read):
    """PATH set in the system crontab, /etc/cron.d, root's own crontab and anacron's table, for the jobs there."""
    files = ['/etc/crontab', '/var/spool/cron/crontabs/root', '/var/spool/cron/root']
    try:
        files += sorted('/etc/cron.d/' + n for n in os.listdir(Path(root, 'etc/cron.d'))
                        if not n.startswith('.'))[:256]
    except OSError:
        pass
    found = []
    for name in files:
        for line in read(name).split('\n'):          # cron ends a line at a newline only
            setting = None if line.lstrip(_CRON_BLANK).startswith('#') else _cron_setting(line)
            if setting and setting[0] == 'PATH':
                found.append((f'{name} PATH', setting[1]))
    # anacron runs cron.daily, weekly and monthly as root with the PATH its table sets for the jobs after it, the
    # value as written: anacron 2.3 drops the blanks around the name only, and no quotes. A line ends at a newline
    # only: a \r, form feed or any other line break Python knows stays in the value.
    for line in read('/etc/anacrontab').split('\n'):
        match = re.match(r'[ \t]*PATH[ \t]*=(.*)$', line)
        if match:
            found.append(('/etc/anacrontab PATH', match.group(1)))
    return found


def _assignments(text):
    """The VAR=value pairs on one systemd Environment= line, as systemd reads its words: quotes anywhere in a word,
    and C escapes decoded, inside quotes too (`PATH=/usr/bin\\x3a/tmp/x` is two folders). An escape systemd does not
    know, or unbalanced quotes, end the line: the assignments before it are kept. One whose name is not a shell
    variable's, or whose value is not UTF-8 systemd takes, is left out, as systemd leaves it out."""
    from .persistence_watch import _unichar_ok, _unit_words
    pairs = [word.split('=', 1) for word in _unit_words(text, strict=True) if '=' in word]
    return [[name, value] for name, value in pairs
            if re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*', name) and all(_unichar_ok(ord(c)) for c in value)]


def _drop_in_names(name):
    """The drop-in folders a service reads, most specific first (systemd 255): its own, its template's for an
    instance (worker@blue.service reads worker@.service.d), the prefixes of its name before any @, longest first
    (web-api@x-y.service reads web-.service.d, never web-api@x-.service.d), then service.d."""
    base, at, instance = name[:-len('.service')].partition('@')
    parts = base.split('-')
    return [f'{name}.d', *([f'{base}@.service.d'] if at and instance else []),
            *('-'.join(parts[:i]) + '-.service.d' for i in range(len(parts) - 1, 0, -1)), 'service.d']


def _masked(path):
    """A unit file systemd will not load: linked to /dev/null, or empty (systemd.unit(5))."""
    try:
        return os.readlink(path) == '/dev/null'
    except OSError:
        pass
    try:
        return os.stat(path).st_size == 0
    except OSError:
        return False


# Where systemd 255 looks for system.conf's drop-ins, first to last: a drop-in hides one of the same name further on.
SYSTEM_CONF_DROP_IN_FOLDERS = ('/etc/systemd/system.conf.d', '/run/systemd/system.conf.d',
                               '/usr/local/lib/systemd/system.conf.d', '/usr/lib/systemd/system.conf.d')
# What systemd 255 refuses in a section header's name (string_is_safe, and valid UTF-8): a control character, a
# quote, a backslash or DEL; U+FFFD stands for bytes that are not UTF-8, which `read` replaced.
_UNSAFE_SECTION = re.compile('[\x00-\x1f\x7f"\'\\\\\ufffd]')


def _default_environment_path(root, read):
    """[(where it is set, PATH)] for the PATH in systemd's DefaultEnvironment=, which every service gets, read as
    systemd 255's manager reads it: /etc/systemd/system.conf, then the .conf drop-ins of every folder in name order.
    Lines are put together as in a unit file, and only a setting in [Manager] counts. An empty DefaultEnvironment=
    empties the list, and a later PATH replaces an earlier one. A section header without its `]`, or with a control
    character, quote, backslash or byte that is not UTF-8 in its name, stops the reading there, and no later file is
    read. A drop-in whose name starts with a dot is not read."""
    chosen = {}
    for folder in SYSTEM_CONF_DROP_IN_FOLDERS:
        try:
            names = os.listdir(Path(root, folder.lstrip('/')))
        except OSError:
            continue
        for conf in names:
            if conf.endswith('.conf') and not conf.startswith('.'):
                chosen.setdefault(conf, f'{folder}/{conf}')
    path = None
    for name in ['/etc/systemd/system.conf'] + [chosen[conf] for conf in sorted(chosen)]:
        section = None
        for raw_line in _unit_lines(read(name)):
            line = raw_line.strip(' \t\n\r')
            if line.startswith('['):
                if not line.endswith(']') or _UNSAFE_SECTION.search(line[1:-1]):
                    return [path] if path else []
                section = line[1:-1]
                continue
            key, equals, value = line.partition('=')
            if section != 'Manager' or not equals or key.rstrip(' \t\n\r') != 'DefaultEnvironment':
                continue
            value = value.strip(' \t\n\r')
            if not value:
                path = None
            for env_key, env_value in _assignments(value):
                if env_key == 'PATH':
                    path = (f'{name} DefaultEnvironment', env_value)
    return [path] if path else []


def _service_paths(root, read):
    """PATH for every service: systemd's default environment, and the PATH each service that runs as root sets
    itself, in its unit file, its drop-ins or an environment file they name."""
    found = _default_environment_path(root, read)
    units = {}                      # name: its file, from the folder that takes precedence
    drop_in_folders = {}            # unit folder: {drop-in folder name: its .conf names}
    for folder in UNIT_FOLDERS:
        try:
            names = sorted(os.listdir(Path(root, folder.lstrip('/'))))
        except OSError:
            continue
        for name in names:
            if name.endswith('.service') and name not in units:
                units[name] = f'{folder}/{name}'
            elif name.endswith('.service.d') or name == 'service.d':
                try:
                    confs = sorted(n for n in os.listdir(Path(root, folder.lstrip('/'), name)) if n.endswith('.conf'))
                except OSError:
                    continue
                drop_in_folders.setdefault(folder, {})[name] = confs
    for name in sorted(units)[:MAX_UNITS]:
        if _masked(Path(root, units[name].lstrip('/'))):
            continue                # masked: its drop-ins give no service a PATH
        # A drop-in of one name is taken from the first place systemd looks: each unit folder in turn, and in each
        # the unit's own folder, then those of its name's prefixes, longest first (web-api.service reads
        # web-.service.d), then service.d, which every service reads. All are then applied in name order.
        chosen = {}
        for folder in UNIT_FOLDERS:
            for drop_in in _drop_in_names(name):
                for conf in drop_in_folders.get(folder, {}).get(drop_in, ()):
                    chosen.setdefault(conf, f'{folder}/{drop_in}/{conf}')
        files = [units[name]] + [chosen[conf] for conf in sorted(chosen)]
        # systemd applies EnvironmentFile= after Environment=, whatever their order, so a PATH from a file wins.
        user, set_by = None, dict(environment=None, file=None)   # each: (path, where it was set, in the unit)
        dynamic = False
        for file in files:
            section = None
            for raw_line in _unit_lines(read(file)):
                line = raw_line.strip()
                if line.startswith('['):
                    section = line
                    continue
                if section != '[Service]' or '=' not in line or line.startswith(('#', ';')):
                    continue
                key, _, value = (part.strip() for part in line.partition('='))
                if key == 'User':
                    user = value or None
                elif key == 'DynamicUser':
                    # A later DynamicUser=no, as in a drop-in, runs the service as root again; a value systemd
                    # cannot read as yes or no is ignored, and the one before it stands.
                    dynamic = SYSTEMD_BOOLEANS.get(value.lower(), dynamic)
                elif key == 'Environment':
                    if not value:
                        set_by['environment'] = None                  # an empty assignment resets the list
                    for env_key, env_value in _assignments(value):
                        if env_key == 'PATH':
                            set_by['environment'] = (env_value, f'{file} Environment', True)
                elif key == 'EnvironmentFile':
                    if not value:
                        set_by['file'] = None                         # an empty assignment resets the list
                    env_file = value.lstrip('-')
                    env_path = _env_file(read(env_file)).get('PATH') if env_file.startswith('/') else None
                    if env_path is not None:
                        set_by['file'] = (env_path, f'{env_file} (EnvironmentFile of {name})', False)
        if dynamic and user is None:
            user = name.removesuffix('.service')    # the name systemd gives the dynamic account
        # An account of that name that is already there is used, not a dynamic one: User=root runs as root.
        if not (set_by['file'] or set_by['environment']) or user not in (None, 'root', '0'):
            continue                # the default path, or a service that does not run as root
        path, where, in_unit = set_by['file'] or set_by['environment']
        # In a unit file, %h is the home of the account the service runs as: root's. A part with any other
        # specifier, or with one in an environment file, is not known for certain and is left out.
        parts = [part.replace('%h', '/root') if in_unit else part for part in path.split(':')]
        found.append((f'{name}: {where}', ':'.join(part for part in parts if '%' not in part)))
    return found


def _unit_lines(text):
    """A unit file's lines as systemd reads them (systemd 255). read_line ends a line at \\n, \\r or a NUL, and
    reads a \\n and a \\r next to each other, either way round, and a NUL after them, as one end of a line.
    config_parse then drops a line whose first mark past the blanks is # or ;, even inside a continued line, and a
    line that ends in an odd number of backslashes goes on in the next, the last backslash read as a space. A
    continued line the file ends in is still read. The parts are joined once, so many continued lines cost no more
    than one long one."""
    lines = re.split(r'(?:\n\r?|\r\n?)\0?|\0', text.removeprefix('\ufeff'))
    if lines and lines[-1] == '':
        lines.pop()
    parts = None
    for physical in lines:
        if physical.lstrip(' \t')[:1] in ('#', ';'):
            continue
        # What a continued line was joined to ends in a space, so only this line's own backslashes count.
        if (len(physical) - len(physical.rstrip('\\'))) % 2:
            if parts is None:
                parts = []
            parts.append(physical[:-1] + ' ')
            continue
        if parts is None:
            yield physical
        else:
            parts.append(physical)
            yield ''.join(parts)
        parts = None
    if parts is not None:
        yield ''.join(parts)                    # a file that ends inside a continued line: systemd reads what it has


TRUSTED_UID, TRUSTED_GID = 0, 0


def _env_file(text):
    """The settings in an EnvironmentFile= as systemd reads them (env-file.c, systemd 255), the last of a name winning.
    A line whose first mark is # or ; is a comment. Outside quotes a backslash keeps the next character, or joins the
    next line, and white space around the name, after = and at the end is dropped; inside double quotes a backslash
    keeps only one of "\\`$, or joins the next line; inside single quotes nothing is special; quoted and plain parts
    make one value. `export PATH=` names no PATH."""
    found, state, key, value, cut = {}, 'pre_key', [], [], None

    def done():
        found[''.join(key).rstrip(' \t')] = ''.join(value[:cut] if state == 'value' and cut is not None else value)
    for c in text:
        if state == 'pre_key':
            if c in '#;':
                state = 'comment'
            elif c not in ' \t\n\r':
                state, key = 'key', [c]
        elif state == 'key':
            if c in '\n\r':
                state = 'pre_key'               # a line with no = sets nothing
            elif c == '=':
                state, value, cut = 'pre_value', [], None
            else:
                key.append(c)
        elif state in ('pre_value', 'value') and c in '\n\r':
            done()
            state = 'pre_key'
        elif state == 'pre_value':
            if c in '\'"\\':
                state = {"'": 'single', '"': 'double', '\\': 'value_escape'}[c]
            elif c not in ' \t':
                state = 'value'
                value.append(c)
        elif state == 'value':
            if c == '\\':
                state, cut = 'value_escape', None
            else:
                cut = None if c not in ' \t' else len(value) if cut is None else cut
                value.append(c)
        elif state == 'value_escape':
            state = 'value'
            value.extend(() if c in '\n\r' else c)
        elif state == 'single':
            if c == "'":
                state = 'pre_value'
            else:
                value.append(c)
        elif state == 'double':
            if c in '"\\':
                state = 'pre_value' if c == '"' else 'double_escape'
            else:
                value.append(c)
        elif state == 'double_escape':
            state = 'double'
            value.extend(c if c in '"\\`$' else () if c == '\n' else '\\' + c)
        elif state == 'comment':
            state = 'comment_escape' if c == '\\' else 'pre_key' if c in '\n\r' else 'comment'
        else:                                   # a comment's backslash joins no line (systemd 254 on)
            state = 'pre_key' if c in '\n\r' else 'comment'
    if state not in ('pre_key', 'key', 'comment', 'comment_escape'):
        done()
    return found


def _resolve(real, path):
    """Where `path` leads, following symlinks inside `real` (absolute targets start from it), or None."""
    parts, done, hops = [p for p in path.split('/') if p], [], 0
    while parts:
        part = parts.pop(0)
        if part == '..':
            done = done[:-1]
            continue
        if part == '.':
            continue
        here = os.path.join(real, *done, part)
        try:
            target = os.readlink(here)
        except (OSError, ValueError):           # ValueError: a NUL byte, which no file's name holds
            done.append(part)
            continue
        hops += 1
        if hops > 40:
            return None
        if target.startswith('/'):
            done = []
        parts = [p for p in target.split('/') if p] + parts
    return '/' + '/'.join(done)


def _writable_by_others(info, path=None):
    """Whether an account other than root can change this file or folder."""
    return info.st_uid != TRUSTED_UID or bool(info.st_mode & 0o002) or bool(_group_writers(info, path))


def _group_writers(info, path, trusted_uid=None, trusted_gid=None):
    """Who other than root and its owner can write through the group bits: the file's group, or, with an access ACL
    (`setfacl -m u:bob:rwx`), each account and group an entry lets write. As Linux checks it, an ACL counts only
    while the group bits, its mask, allow writing, and then its owning group's entry, not the group bits, is that
    group's. Root's account and group are TRUSTED_UID and TRUSTED_GID unless given."""
    uid = TRUSTED_UID if trusted_uid is None else trusted_uid
    gid = TRUSTED_GID if trusted_gid is None else trusted_gid
    if not info.st_mode & 0o020:
        return []
    entries = _acl(path)
    if entries is None:
        return [] if info.st_gid == gid else [f'group {info.st_gid}']
    users, groups, owning_group = posix_acl.granted(entries, 0o2)
    return ([f'UID {who}' for who in sorted(users - {uid})]
            + ([f'group {info.st_gid}'] if owning_group and info.st_gid != gid else [])
            + [f'group {who}' for who in sorted(groups - {gid})])


def _acl(path):
    """A file's access ACL as [(tag, permissions, id)], or None when it has none beyond its mode bits, or it cannot
    be read or understood."""
    if path is None:
        return None
    try:
        return posix_acl.read(path)
    except (OSError, ValueError):
        return None


def _sticky_protects(info, child):
    """Whether a writable folder's sticky bit keeps others from swapping the folder below it on the way to a path
    entry. With the sticky bit, only an entry's owner, the folder's owner or root can rename or remove the entry, so
    a root-owned folder in a root-owned sticky folder stays put. If the folder below does not exist yet, anyone who
    can write here can create it, if another account owns it, that account can move it, and if it is a link, the
    links it leads through may not be root's."""
    if not info.st_mode & stat.S_ISVTX or info.st_uid != TRUSTED_UID or child is None:
        return False
    try:
        below = os.lstat(child)
    except (OSError, ValueError):
        return False
    # A link below only names somewhere else: the chain it leads through, which may run through links another
    # account owns, is not protected by this folder's sticky bit.
    return below.st_uid == TRUSTED_UID and not stat.S_ISLNK(below.st_mode)


def _who(info, path=None):
    if info.st_mode & 0o002:
        return 'everyone'
    if info.st_uid != TRUSTED_UID:
        return f'its owner, UID {info.st_uid}'
    writers = _group_writers(info, path)
    return ', '.join(writers) + (' (by its ACL)' if _acl(path) is not None else '')


def search_path(root='/'):
    """Writable folders on root's command search path, writable programs in them, and relative entries."""
    real = os.path.realpath(root)
    folders, programs, relative = {}, {}, {}
    entries = {}
    for where, value in _paths(root):
        for item in value.split(':'):
            if not item.startswith('/'):
                relative.setdefault(item or '(empty)', where)
            else:
                entries.setdefault(os.path.normpath(item), where)
    for folder, where in sorted(entries.items()):
        # The folder and every one above it: whoever can rename a parent can swap the folder. A folder that is a
        # symlink is walked twice: up from its own path, and up from where it leads.
        for start in dict.fromkeys(p for p in (folder, _resolve(real, folder)) if p):
            current, child = start, None
            while True:
                try:
                    info = os.stat(Path(real, current.lstrip('/')), follow_symlinks=True)
                except (OSError, ValueError):   # ValueError: a NUL byte (secure_path="/x\0"), which no path holds
                    info = None
                # The path entry itself is reported whenever another account can write to it: anyone who can add a
                # file there can add a program. A folder above it only matters if the way down can be swapped.
                here = Path(real, current.lstrip('/'))
                if info is not None and stat.S_ISDIR(info.st_mode) and _writable_by_others(info, here) and \
                        not _sticky_protects(info, child):
                    folders.setdefault(current, dict(on_path=folder, set_in=where, writable_by=_who(info, here)))
                if current == '/':
                    break
                child = Path(real, current.lstrip('/'))
                current = os.path.dirname(current)
        try:
            names = sorted(os.listdir(Path(real, folder.lstrip('/'))))[:8192]
        except (OSError, ValueError):
            continue
        for name in names:
            path = os.path.join(folder, name)
            here = Path(real, path.lstrip('/'))
            try:
                info = os.stat(here, follow_symlinks=True)
            except OSError:
                continue
            if stat.S_ISREG(info.st_mode) and info.st_mode & 0o111 and _writable_by_others(info, here):
                programs.setdefault(path, dict(writable_by=_who(info, here)))
    return folders, programs, relative


# ------------------------------------------------------------------ snapshot, baseline and check

def snapshot(*, root='/', review=None, budget=MAX_SECONDS):
    from . import hardening_review
    rows = (review or hardening_review.review)(root)['checks']
    checks = {r['id']: dict(state=r['state'], observed=r['observed'], title=r['title']) for r in rows}
    for row in rows:
        if row['id'] == 'auto_updates' and isinstance(row.get('update_evidence'), dict):
            checks[row['id']]['assessment_method'] = row['update_evidence'].get('method')
    caps, gaps = file_capabilities(root, budget=budget)
    folders, programs, relative = search_path(root)
    return dict(checks=checks, capabilities=caps, folders=folders, programs=programs, relative=relative, gaps=gaps)


def _write(path, value):
    path = Path(path).expanduser()
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    handle, temporary = tempfile.mkstemp(prefix='.hardening-', dir=path.parent)
    try:
        os.fchmod(handle, 0o600)
        with os.fdopen(handle, 'w', encoding='utf-8') as stream:
            json.dump(value, stream, sort_keys=True, separators=(',', ':'))
        os.replace(temporary, path)
    except BaseException:
        if os.path.exists(temporary):
            os.unlink(temporary)
        raise


PARTS = dict(checks='the settings checks', capabilities='file capabilities', folders='writable folders',
             programs='writable programs', relative='relative search path entries')


def _read(path):
    path = Path(path).expanduser()
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        raise HardeningError(f'no hardening baseline at {path}; run megalodon hardening baseline') from None
    except OSError as exc:
        raise HardeningError(f'hardening baseline {path} cannot be opened: {exc.strerror}') from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise HardeningError(f'hardening baseline {path} must be a mode-600 file owned by you')
        raw = os.read(fd, MAX_MANIFEST_BYTES + 1)
    finally:
        os.close(fd)
    try:
        value = json.loads(raw)
    except (ValueError, RecursionError):
        raise HardeningError('hardening baseline is not valid JSON') from None
    if type(value) is not dict or value.get('schema') != SCHEMA:
        raise HardeningError('hardening baseline has an unsupported format')
    # A part that is not there is not an empty one: read as empty, it would hide what was there or report all of it.
    missing = [name for key, name in PARTS.items() if key not in value]
    if type(value.get('checks')) is dict and any(type(was) is dict and 'observed' not in was
                                                 for was in value['checks'].values()):
        missing.append('what a check read')
    if missing:
        raise HardeningError(f"hardening baseline {path} is incomplete. Missing: {', '.join(missing)}. Nothing was "
                             'compared. Review this computer, then record a new one with megalodon hardening '
                             'baseline --replace')
    # Each part must have its type: a baseline changed by hand or by someone else is refused
    # with this message, not a traceback.
    shapes = dict(checks=dict, capabilities=dict, folders=dict, programs=dict, relative=dict, root=str)
    if any(key in value and type(value[key]) is not kind for key, kind in shapes.items()) or \
            not all(type(was) is dict and type(was.get('state')) is str for was in value['checks'].values()) or \
            not all(type(was) is dict and type(was.get('caps')) is list and all(type(c) is str for c in was['caps'])
                    for was in value.get('capabilities', {}).values()):
        raise HardeningError('hardening baseline has an unsupported format')
    return value


def _finding(rule, subject, detail, severity=None, **extra):
    default, techniques, summary = RULES[rule]
    return dict(rule_id=rule, severity=severity or default, techniques=techniques, subject=subject, detail=detail,
                summary=summary, **extra)


def _writable_by(entry):
    return entry.get('writable_by') if type(entry) is dict else None


def _writers(text):
    """The accounts and groups a recorded `writable_by` names, as a set: `everyone` and `its owner, UID N` are one
    each, an ACL's list is split, and whether it came by an ACL does not change who can write."""
    if type(text) is not str:
        return None
    text = text.removesuffix(' (by its ACL)')
    return {text} if text == 'everyone' or text.startswith('its owner, ') else set(text.split(', '))


def _wider(before, now):
    """Whether an account that could not write to a folder or program before can now: it was not writable by
    another account, or an account or group that could not write to it before can now. One writable by everyone
    can get no wider. Fewer writers, or the same ones now named by an ACL, is not wider."""
    if before is None:
        return True
    was, writers = _writers(_writable_by(before)), _writers(now['writable_by'])
    return was is None or ('everyone' not in was and not writers <= was)


def _before(entry):
    return f" (before: {_writable_by(entry)})" if _writable_by(entry) else ''


def compare(old, new):
    """Findings for what got weaker since `old`; with old None, only what is already a back door."""
    findings = []
    first = old is None
    old = old or dict(checks={}, capabilities={}, folders={}, programs={}, relative={})
    for check, now in sorted(new['checks'].items()):
        was = old['checks'].get(check)
        if (was and check == 'auto_updates' and now.get('assessment_method')
                and was.get('assessment_method') != now['assessment_method']):
            findings.append(_finding('HARDENING_EVIDENCE_GAP', f'hardening:{check}',
                                     'Automatic-update assessment method changed; review baseline compatibility.', check=check))
            continue
        if was and check == 'auto_updates' and was['state'] in ('pass', 'review') and now['state'] == 'unknown':
            findings.append(_finding('HARDENING_EVIDENCE_GAP', f'hardening:{check}',
                                     f"{now['title']}: observation is now unknown", check=check))
            continue
        if was and was['state'] in ORDER and now['state'] in ORDER and ORDER[now['state']] > ORDER[was['state']]:
            findings.append(_finding('HARDENING_WEAKENED', f'hardening:{check}',
                                     f"{now['title']}: {was['observed']} → {now['observed']} "
                                     f"({was['state']} → {now['state']})",
                                     severity='HIGH' if check in HIGH_CHECKS else 'MEDIUM', check=check))
    for path, entry in sorted(new['capabilities'].items()):
        was = old['capabilities'].get(path, {})
        before = set(was.get('caps', []))
        # A capability that was only permitted and is now also effective is switched on: count it as added.
        if was and entry['effective'] and not was.get('effective'):
            before = set()
        added = sorted(set(entry['caps']) - before)
        if not added or (first and not _backdoor(path, entry['caps'])):
            continue
        text = f"{path} holds cap_{', cap_'.join(c.lower() for c in entry['caps'])}" \
               f"{'+ep' if entry['effective'] else '+p'}"
        if _backdoor(path, added):
            findings.append(_finding('FILE_CAPABILITY_BACKDOOR', f'file:{path}', text, path=path, caps=entry['caps']))
        elif ROOT_CAPS & set(added):
            findings.append(_finding('FILE_CAPABILITY_ADDED', f'file:{path}', text, path=path, caps=entry['caps']))
        else:
            findings.append(_finding('FILE_CAPABILITY_CHANGED', f'file:{path}', text, path=path, caps=entry['caps']))
    if not first:
        for folder, entry in sorted(new['folders'].items()):
            if _wider(old['folders'].get(folder), entry):
                findings.append(_finding('PATH_FOLDER_WRITABLE', f'file:{folder}',
                                         f"{folder} can be written by {entry['writable_by']}"
                                         f"{_before(old['folders'].get(folder))} "
                                         f"(on the search path through {entry['on_path']}, set in {entry['set_in']})",
                                         severity='CRITICAL' if entry['writable_by'] == 'everyone' else None,
                                         path=folder))
        for program, entry in sorted(new['programs'].items()):
            if _wider(old['programs'].get(program), entry):
                findings.append(_finding('PROGRAM_WRITABLE', f'file:{program}',
                                         f"{program} can be changed by {entry['writable_by']}"
                                         f"{_before(old['programs'].get(program))}",
                                         severity='CRITICAL' if entry['writable_by'] == 'everyone' else None,
                                         path=program))
        for item, where in sorted(new['relative'].items()):
            if item not in old['relative']:
                findings.append(_finding('PATH_HAS_RELATIVE_ENTRY', f'path:{item}',
                                         f'root\'s search path has the entry {item!r}, set in {where}'))
    findings.sort(key=lambda f: (RANK.index(f['severity']), f['subject']))
    return findings


def _counts(state):
    return dict(checks=len(state['checks']), file_capabilities=len(state['capabilities']),
                writable_folders=len(state['folders']), writable_programs=len(state['programs']))


def baseline(manifest=DEFAULT_MANIFEST, *, replace=False, root='/', review=None, budget=MAX_SECONDS):
    path = Path(manifest).expanduser()
    if path.exists() and not replace:
        raise HardeningError(f'{path} exists; use accept to record the reviewed state')
    state = snapshot(root=root, review=review, budget=budget)
    _write(path, dict(schema=SCHEMA, recorded_at=_now(), root=os.path.realpath(root),
                      **{k: v for k, v in state.items() if k != 'gaps'}))
    # A back door already in place is reported now, not recorded as normal; so is what is already exposed.
    return dict(schema=REPORT_SCHEMA, action='baseline', manifest=str(path), findings=compare(None, state),
                exposures=dict(writable_folders=state['folders'], writable_programs=state['programs'],
                               relative_entries=state['relative'],
                               failing=sorted(k for k, v in state['checks'].items() if v['state'] == 'fail')),
                **_counts(state), gaps=state['gaps'])


def check(manifest=DEFAULT_MANIFEST, *, root=None, review=None, budget=MAX_SECONDS):
    old = _read(manifest)
    root = root or old.get('root', '/')
    new = snapshot(root=root, review=review, budget=budget)
    removed = sorted(set(old.get('capabilities', {})) - set(new['capabilities']))
    return dict(schema=REPORT_SCHEMA, action='check', manifest=str(Path(manifest).expanduser()), checked_at=_now(),
                baseline_recorded_at=old.get('recorded_at'), findings=compare(old, new),
                capabilities_removed=removed, **_counts(new), gaps=new['gaps'],
                note='After review, `megalodon hardening accept` records the current state.')


def accept(manifest=DEFAULT_MANIFEST, *, root=None, review=None, budget=MAX_SECONDS):
    old = _read(manifest)
    return dict(baseline(manifest, replace=True, root=root or old.get('root', '/'), review=review, budget=budget),
                action='accept')
