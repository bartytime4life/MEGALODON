#!/usr/bin/env python3
"""Read-only systemd and local journal evidence for MEGALODON on Linux."""
import argparse
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import selectors
import shlex
import shutil
import stat
import subprocess
import time
import tomllib

FIXES = {
    967: '915f9019f0156edf181d8ad4a10370ef73e94cb8',
    969: '8f3edf4d4ac56d5674fa7d29c4005d12f1f24a62',
    970: 'b15277d8e73784b1ab236b8ee163699c7800c0d6',
}
# From megalodon/schedule.py after the three fixes. Calendar intervals are seconds.
LIVE = {
    'listeners', 'devices', 'webroot', 'ancestry', 'commands', 'credentials',
    'container-escapes', 'ransomware', 'egress',
}
RETIRED = {'devices', 'listeners', 'webroot'}
INTERVAL = {
    'respond': 300, 'enforce': 60, 'heartbeat': 300, 'timeline-push': 300,
    'evidence-push': 300, 'logins': 300, 'tamper': 900, 'persistence': 900,
    'logwatch': 900, 'ebpf': 900, 'containers': 900, 'hardening': 3600,
    'packages': 3600, 'boot': 3600, 'rootkit': 3600, 'doors': 3600, 'binaries': 86400,
    'secrets': 86400, 'vulns': 86400, 'report': 86400, 'clock': 900, 'tpm': 86400, 'rhythm': 3600,
    'web-crashes': 3600, 'trust': 3600, 'assets': 3600, 'recovery': 3600, 'malware': 86400,
    'guardian-notify': 60, 'assistants': 3600, 'extensions': 3600, 'access': 3600, 'keys': 3600,
}
BASELINE = {
    **{job: job + '.json' for job in (
        'binaries', 'boot', 'containers', 'devices', 'ebpf', 'egress', 'hardening',
        'listeners', 'logins', 'packages', 'persistence', 'ransomware', 'secrets',
        'tamper', 'webroot', 'tpm', 'trust',
    )},
    'logwatch': 'log-integrity.json', 'respond': 'response-policy.toml', 'recovery': 'recovery-targets.json',
    'assets': 'assets.json', 'malware': 'malware.json', 'extensions': 'extensions.json',
}
EGRESS = {'heartbeat', 'timeline-push', 'evidence-push'}
COMMAND_OVERRIDES = {
    'respond': ('respond', 'run'), 'enforce': ('enforce', 'run'),
    'guardian-notify': ('guardian', 'notify'),
    'guardian-screen@': ('guardian', 'screen', 'answer'), 'heartbeat': ('heartbeat', 'send'), 'timeline-push': ('timeline', 'push'),
    'evidence-push': ('evidence', 'push'), 'commands': ('commands', 'record'),
    'container-escapes': ('containers', 'watch'), 'report': ('report',), 'hud': ('hud',),
}
NAME = re.compile(r'megalodon-[A-Za-z0-9_.@-]{1,90}\.(?:service|timer)')
PATH = re.compile(r'/[A-Za-z0-9_./+@ -]{1,320}')
SHA = re.compile(r'[a-f0-9]{40}(?:[a-f0-9]{24})?')
ACTIVE_LINK = {'enabled', 'enabled-runtime', 'linked', 'linked-runtime'}
ACCOUNTS = {}
MAX_COMMAND_BYTES = 2 * 1024 * 1024
JOURNAL_RECORDS = 80
SHADOW_RECORDS = 512
SHADOW_REPORT_LIMIT = 128 * 1024
SHADOW_SERVICE = 'megalodon-respond.service'
SHADOW_GAPS = 'shadow pass with reported gaps'
SHADOW_CLEAR = 'shadow pass reported no gaps'
JSON_BRACKETS = re.compile(r'"(?:[^"\\]|\\.)*"|[{}\[\]]')
MAX_TRACKED_BYTES = 64 * 1024 * 1024
MAX_TRACKED_FILES = 1024
UID = os.geteuid()
ME = Path.home()
RUNTIME = Path(f'/run/user/{UID}')
STARTED = '39f53479d3a045ac8e11786248231fbf'
STARTING = '7d4958e842da4a758f6c1cdc7b36dcc5'
STOPPED = '9d1aaa27d60140bd96365438aad20286'
FAILED = 'd9b373ed55a64feb8242e02dbe79a49c'
RESTART = '5eb03494b6584870a536b337290809b3'
MAIN_EXIT = '98e322203f7a4ed290d09fe03c09fe15'
JOURNAL_FIELDS = (
    'MESSAGE,MESSAGE_ID,UNIT,USER_UNIT,EXIT_CODE,EXIT_STATUS,_PID,_UID,'
    '_SYSTEMD_UNIT,_SYSTEMD_USER_UNIT,INVOCATION_ID,_SYSTEMD_INVOCATION_ID,_COMM,_STREAM_ID,_LINE_BREAK'
)
PROPS = (
    'Id,LoadState,ActiveState,SubState,UnitFileState,FragmentPath,DropInPaths,NeedDaemonReload,'
    'User,DynamicUser,MainPID,InvocationID,Type,Result,NRestarts,RestartUSec,SuccessExitStatus,'
    'ExecMainCode,ExecMainStatus,ExecMainStartTimestampMonotonic,ExecMainExitTimestampMonotonic,'
    'Triggers,'
    'ExecStart,Environment,EnvironmentFiles,WorkingDirectory,PrivateNetwork'
)


def command(argv, timeout=5):
    # No shell, pager, traceback, or forwarding of stdout/stderr to the terminal.
    # Pin the workstation user bus to its local Unix socket.
    env = {k: os.environ[k] for k in (
        'HOME', 'USER', 'LOGNAME', 'XDG_RUNTIME_DIR', 'XDG_CONFIG_HOME',
    ) if k in os.environ}
    env.update(PATH='/usr/bin:/bin', LC_ALL='C', TZ='UTC', SYSTEMD_COLORS='0',
               GIT_OPTIONAL_LOCKS='0', GIT_CONFIG_GLOBAL='/dev/null',
               GIT_CONFIG_SYSTEM='/dev/null', GIT_NO_REPLACE_OBJECTS='1',
               GIT_NO_LAZY_FETCH='1', GIT_TERMINAL_PROMPT='0', GIT_ALLOW_PROTOCOL='',
               DBUS_SESSION_BUS_ADDRESS=f'unix:path={RUNTIME}/bus')
    deadline = time.monotonic() + timeout
    try:
        with subprocess.Popen(argv, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL) as process:
            try:
                output = bytearray()
                with selectors.DefaultSelector() as selector:
                    selector.register(process.stdout, selectors.EVENT_READ)
                    while True:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0 or not selector.select(remaining):
                            return 125, ''
                        chunk = os.read(process.stdout.fileno(), 65536)
                        if not chunk:
                            break
                        output.extend(chunk)
                        if len(output) > MAX_COMMAND_BYTES:
                            return 125, ''
                code = process.wait(timeout=max(0, deadline - time.monotonic()))
                return code, output.decode('utf-8', errors='replace')
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait()
    except (OSError, subprocess.TimeoutExpired):
        return 125, ''


def read_regular(path, limit=262144):
    # Never follow the final symlink, read a special file, or open a named secret.
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        with os.fdopen(fd, 'rb') as src:
            info = os.fstat(src.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
                return None, 'nonregular or oversized'
            data = src.read(limit + 1)
            return (data, 'readable') if len(data) <= limit else (None, 'oversized')
    except FileNotFoundError:
        return None, 'missing'
    except PermissionError:
        return None, 'permission unavailable'
    except (OSError, ValueError):
        return None, 'unreadable or symlink'


def present(path):
    try:
        info = path.stat(follow_symlinks=False)
        return 'present' if stat.S_ISREG(info.st_mode) else 'nonregular or symlink'
    except FileNotFoundError:
        return 'missing'
    except (OSError, ValueError):
        return 'permission or visibility unavailable'


def owner(path):
    try:
        return path.stat().st_uid
    except OSError:
        return None


def safe_path(value):
    return str(value) if PATH.fullmatch(str(value)) else '[path withheld]'


def number(value):
    return int(value) if isinstance(value, str) and re.fullmatch(r'[0-9]{1,20}', value) else 0


def stamp(us):
    if not 0 < us < 5_000_000_000_000_000:
        return 'unknown'
    return datetime.fromtimestamp(us / 1_000_000, timezone.utc).strftime('%Y-%m-%d %H:%M:%SZ')


def directories(scope):
    if scope == 'system':
        roots = ('/etc/systemd/system.control', '/run/systemd/system.control',
                 '/run/systemd/transient', '/run/systemd/generator.early',
                 '/etc/systemd/system', '/etc/systemd/system.attached',
                 '/run/systemd/system', '/run/systemd/system.attached', '/run/systemd/generator',
                 '/usr/local/lib/systemd/system', '/usr/lib/systemd/system', '/run/systemd/generator.late')
        return tuple(map(Path, roots))
    config = Path(os.environ.get('XDG_CONFIG_HOME', ME / '.config'))
    data = Path(os.environ.get('XDG_DATA_HOME', ME / '.local/share'))
    return tuple(dict.fromkeys((
        config / 'systemd/user.control', RUNTIME / 'systemd/user.control',
        RUNTIME / 'systemd/transient', RUNTIME / 'systemd/generator.early',
        config / 'systemd/user', ME / '.config/systemd/user', Path('/etc/systemd/user'),
        RUNTIME / 'systemd/user', Path('/run/systemd/user'), RUNTIME / 'systemd/generator',
        data / 'systemd/user', Path('/usr/local/share/systemd/user'),
        Path('/usr/share/systemd/user'), Path('/usr/local/lib/systemd/user'),
        Path('/usr/lib/systemd/user'), RUNTIME / 'systemd/generator.late',
    )))


def ctl(scope, *args):
    return command(['/usr/bin/systemctl', *(['--user'] if scope == 'user' else []),
                    '--no-pager', *args])


def inventory(scope):
    files, links = defaultdict(list), set()
    roots = directories(scope)
    for root in roots:
        try:
            entries = sorted(root.iterdir())
        except OSError:
            continue
        for item in entries:
            if NAME.fullmatch(item.name):
                files[item.name].append(item)
            elif item.name.endswith(('.wants', '.requires', '.upholds')) and item.is_dir():
                try:
                    for link in item.iterdir():
                        if NAME.fullmatch(link.name) and link.is_symlink() and link.exists():
                            links.add(link.name)
                except OSError:
                    continue
    rc, out = ctl(scope, 'list-units', '--all', '--plain', '--no-legend',
                  'megalodon-*.service', 'megalodon-*.timer')
    loaded = {line.split()[0] for line in out.splitlines()
              if line.split() and NAME.fullmatch(line.split()[0])} if rc == 0 else set()
    names = sorted(files.keys() | loaded | links)
    cut = len(names) > 70
    return files, links, names[:70], rc == 0, cut


def properties(scope, names):
    rows = {}
    for offset in range(0, len(names), 24):
        _rc, out = ctl(scope, 'show', '--all', '--property=' + PROPS, *names[offset:offset + 24])
        for block in out.strip().split('\n\n'):
            row = dict(line.split('=', 1) for line in block.splitlines() if '=' in line)
            if NAME.fullmatch(row.get('Id', '')):
                rows[row['Id']] = row
    return rows


def timer_clocks(scope, unit):
    # systemctl formats properties containing USec as timestamps or timespans.
    # Get the underlying uint64 values over the same local bus.
    escaped = ''.join(c if c.isascii() and c.isalnum() else f'_{ord(c):02x}' for c in unit)
    rc, out = command([
        '/usr/bin/busctl', '--' + scope, '--no-pager', '--timeout=3s', 'get-property',
        'org.freedesktop.systemd1', '/org/freedesktop/systemd1/unit/' + escaped,
        'org.freedesktop.systemd1.Timer', 'LastTriggerUSecMonotonic',
        'NextElapseUSecRealtime', 'NextElapseUSecMonotonic',
    ], timeout=4)
    values = [number(line.removeprefix('t ')) for line in out.splitlines() if line.startswith('t ')]
    return values if not rc and len(values) == 3 else None


def disk_unit(path, name, roots):
    # Read the winning fragment. Drop-ins trigger review because they can change effective behavior.
    if path is None or path.resolve() == Path('/dev/null'):
        return {}, False, False
    data, _ = read_regular(path.resolve())
    if data is None:
        return {}, False, False
    lines = data.decode('utf-8', errors='replace').replace('\\\n', ' ').splitlines()
    fields = defaultdict(list)
    section = ''
    for raw_line in lines:
        line = raw_line.strip()
        if line.startswith('[') and line.endswith(']'):
            section = line[1:-1]
        elif '=' in line and not line.startswith(('#', ';')):
            key, value = line.split('=', 1)
            fields[section, key.strip()].append(value.strip())
    stem, extension = name.rsplit('.', 1)
    prefixes = [stem[:i + 1] + '.' + extension for i, character in enumerate(stem) if character == '-']
    drops = any(any((root / (p + '.d')).glob('*.conf'))
                for root in roots for p in (name, extension, *prefixes))
    return fields, drops, any('Managed by megalodon schedule.' in line for line in lines)


def words(value):
    try:
        return shlex.split(value)
    except ValueError:
        return []


def launcher(argv):
    if not argv:
        return '', '', [], False
    exe = argv[0].lstrip('-@:+!')
    search = ''
    index = 1
    if Path(exe).name == 'env':
        while index < len(argv) and re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*=.*', argv[index]):
            key, val = argv[index].split('=', 1)
            if key == 'PYTHONPATH':
                search = val
            index += 1
        if index >= len(argv) or argv[index].startswith('-'):
            return exe, '', [], False
        exe = argv[index]
        index += 1
    if Path(exe).name == 'megalodon':
        return exe, search, argv[index:], True
    if not re.fullmatch(r'python(?:3(?:\.\d+)?)?', Path(exe).name):
        return exe, search, [], False
    ignores_pythonpath = False
    # -s -P: what `schedule` gives root's units, so that they load only what it checked.
    while index < len(argv) and argv[index] in {'-I', '-E', '-B', '-u', '-s', '-S', '-P'}:
        ignores_pythonpath |= argv[index] in {'-I', '-E'}
        index += 1
    if argv[index:index + 2] != ['-m', 'megalodon']:
        return exe, search, [], False
    return exe, '' if ignores_pythonpath else search, argv[index + 2:], True


def root_owned_git_checkout(root):
    """A protected, ordinary root-owned clone; Git indirection keeps its normal refusal."""
    root = Path(root)
    if not root.is_absolute() or '..' in root.parts:
        return False
    try:
        for path in (root, *root.parents, root / '.git'):
            info = os.lstat(path)
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0:
                return False
            # A root-owned entry in a sticky ancestor cannot be replaced by another account.
            sticky_parent = path in root.parents and info.st_mode & stat.S_ISVTX
            if info.st_mode & 0o022 and not sticky_parent:
                return False
        for name in ('config', 'config.worktree'):
            try:
                info = os.lstat(root / '.git' / name)
            except FileNotFoundError:
                if name == 'config.worktree':
                    continue
                return False
            if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
                return False
        # Linked worktrees and separate Git directories need their own metadata-owner evidence.
        for name in ('commondir', 'gitdir'):
            try:
                os.lstat(root / '.git' / name)
            except FileNotFoundError:
                continue
            return False
    except OSError:
        return False
    return True


def git(root, *args):
    # A root-owned wrapper alone does not establish that root controls the repository's settings.
    trust = ['-c', f'safe.directory={root}'] if os.getuid() != 0 and root_owned_git_checkout(root) else []
    return command(['/usr/bin/git', '--no-optional-locks', *trust, '-C', str(root), *args])


def tracked_code_state(root, commit):
    # Compare tracked bytes without git diff: worktree filters could execute
    # user-configured commands. A byte-level mismatch is reported as drift.
    rc, tree = git(root, 'ls-tree', '-rz', commit, '--', 'megalodon', 'pyproject.toml')
    if rc or not tree:
        return 'code drift unknown'
    entries = tree.rstrip('\x00').split('\x00')
    if len(entries) > MAX_TRACKED_FILES:
        return 'code drift unknown'
    status = 'no tracked code changes found'
    total = 0
    root = root.resolve()
    for row in entries:
        header, sep, name = row.partition('\t')
        fields = header.split()
        if not sep or len(fields) != 3 or fields[1] != 'blob' or not SHA.fullmatch(fields[2]):
            return 'code drift unknown'
        path = root / name
        if not path.parent.resolve().is_relative_to(root):
            return 'code drift unknown'
        mode, kind, expected = fields
        if mode == '120000':
            try:
                data = os.fsencode(os.readlink(path))
            except OSError:
                return 'tracked code modified or missing'
        else:
            data, state = read_regular(path, 8 * 1024 * 1024)
            if data is None:
                if state == 'missing':
                    return 'tracked code modified or missing'
                status = 'code drift unknown'
                continue
        total += len(data)
        if total > MAX_TRACKED_BYTES:
            return 'code drift unknown'
        header = f'{kind} {len(data)}\x00'.encode()
        actual = hashlib.new('sha1' if len(expected) == 40 else 'sha256', header + data).hexdigest()
        if actual != expected:
            return 'tracked code modified'
    return status


def checkout(root):
    rc, sha = git(root, 'rev-parse', 'HEAD')
    sha = sha.strip()
    if rc or not SHA.fullmatch(sha):
        return 'checkout commit unknown'
    dirty = tracked_code_state(root, sha)
    statuses = []
    for pr, commit in FIXES.items():
        rc, _ = git(root, 'merge-base', '--is-ancestor', commit, sha)
        statuses.append(f'#{pr}=' + {0: 'in history', 1: 'ancestry not established'}.get(rc, 'unknown'))
    return f'checkout {sha} ({dirty}; {", ".join(statuses)})'


def package(executable):
    # Use the lexical venv location. Resolving bin/python first loses the venv identity.
    venv = executable.parent.parent
    candidates = sorted((venv / 'lib').glob('python*/site-packages/megalodon_defense-*.dist-info'))[:12]
    found = []
    for dist in candidates:
        data, _ = read_regular(dist / 'METADATA')
        if data is None:
            continue
        version = re.search(rb'^Version: ([A-Za-z0-9.+-]{1,40})\r?$', data, re.M)
        if version:
            found.append(version[1].decode())
        data, _ = read_regular(dist / 'direct_url.json')
        try:
            commit = json.loads(data or b'{}').get('vcs_info', {}).get('commit_id', '')
        except (ValueError, UnicodeError, AttributeError):
            commit = ''
        if isinstance(commit, str) and SHA.fullmatch(commit):
            found.append(f'package-declared commit {commit}')
    release = venv.parent.resolve()
    if re.fullmatch(r'[A-Za-z0-9.]+-\d{8}T\d{6}Z-[a-f0-9]{8,64}', release.name):
        data, _ = read_regular(release / 'release.json')
        if data is not None:
            try:
                digest = json.loads(data).get('package_sha256')
            except (ValueError, UnicodeError, AttributeError):
                digest = None
            found.append(f'managed release {release.name}')
            if isinstance(digest, str) and re.fullmatch(r'[a-f0-9]{64}', digest):
                found.append(f'manifest-declared package SHA-256 {digest}')
    return ', '.join(found) if found else 'package and revision unresolved without executing the launcher'


@dataclass(frozen=True)
class Context:
    label: str
    uid: int
    home: Path


def account(scope, user=''):
    if user:
        key = user
    else:
        key = '0' if scope == 'system' else str(UID)
    return ACCOUNTS.get(key)


def table(document, section):
    value = document.get(section, {})
    return value if type(value) is dict else None


def config(path):
    data, status = read_regular(path)
    if data is None:
        return None, status
    try:
        return tomllib.loads(data.decode('utf-8')), 'TOML parsed'
    except (ValueError, UnicodeError, RecursionError):
        return None, 'invalid TOML'


def alert_preflight(document, context, cwd, desktop_supported):
    alerts = table(document, 'alerts')
    if alerts is None:
        return 'invalid alert table', 'unknown'
    enabled = alerts.get('enabled', False)
    items = alerts.get('destination', [])
    if type(enabled) is not bool or type(items) is not list or len(items) > 8:
        return 'invalid alert structure', 'unknown'
    if any(type(x) is not dict for x in items):
        return 'invalid alert destinations', 'unknown'
    kinds = {x.get('kind') for x in items if isinstance(x.get('kind'), str)}
    external = 'configured' if enabled and kinds & {'webhook', 'syslog'} else 'none configured'
    allowed = {'enabled', 'min_severity', 'detail', 'sensor_name', 'max_per_minute', 'destination'}
    fields = {'name', 'kind', 'format', 'url_file', 'token_file', 'host', 'port',
              'protocol', 'facility', 'user'}
    limit = alerts.get('max_per_minute', 10)
    severity = alerts.get('min_severity', 'HIGH')
    sensor = alerts.get('sensor_name', '')
    names = set()
    hostname = r'[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?'
    if (set(alerts) - allowed or (enabled and not items)
            or type(limit) is not int or not 1 <= limit <= 120
            or not isinstance(severity, str) or severity.upper() not in ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')
            or alerts.get('detail', 'standard') not in ('minimal', 'standard', 'full')
            or not isinstance(sensor, str) or (sensor and not re.fullmatch(hostname, sensor))):
        return 'invalid alert options', external
    notes = set()
    for item in items:
        name, kind = item.get('name'), item.get('kind')
        if (set(item) - fields or not isinstance(name, str)
                or not re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,31}', name) or name in names
                or kind not in ('webhook', 'syslog', 'desktop')
                or any(type(value) is not (int if key == 'port' else str)
                       for key, value in item.items())):
            return 'invalid alert destination options', 'unknown' if external != 'configured' else external
        names.add(name)
        user = item.get('user', '')
        if kind != 'desktop' and user:
            return 'invalid alert destination options', external
        if kind == 'desktop':
            if (set(item) - {'name', 'kind', 'user'} or (user and not
                    re.fullmatch(r'[a-z_][a-z0-9_-]{0,31}', user))):
                return 'invalid desktop options', external
            if desktop_supported is False:
                return 'desktop kind unsupported by launcher source', external
            if not enabled:
                continue
            target = ACCOUNTS.get(user) if user else context
            if target is None or target.uid == 0 or (context.uid != 0 and target.uid != context.uid):
                notes.add('desktop user prerequisite failed')
            elif not os.access('/usr/bin/notify-send', os.X_OK):
                notes.add('desktop helper unavailable')
            else:
                try:
                    bus = stat.S_ISSOCK(Path(f'/run/user/{target.uid}/bus').stat().st_mode)
                except OSError:
                    bus = False
                notes.add('desktop only; session socket ' + ('visible' if bus else 'unverified'))
        elif kind == 'webhook':
            if not item.get('url_file') or item.get('format', 'json') not in ('json', 'slack', 'discord', 'ntfy'):
                return 'invalid webhook options', external
            if not enabled:
                continue
            for key in ('url_file', 'token_file'):
                name = item.get(key, '')
                if not name:
                    continue
                path = expand(name, context, cwd)
                try:
                    info = path.stat(follow_symlinks=False) if path else None
                    ok = (info and stat.S_ISREG(info.st_mode) and info.st_uid == context.uid
                          and not info.st_mode & 0o077 and 0 < info.st_size <= 4096)
                except (OSError, ValueError):
                    ok = False
                notes.add('webhook secret metadata present; contents unchecked' if ok else
                          'webhook secret metadata missing, refused, or inaccessible')
        else:
            if (not re.fullmatch(hostname, item.get('host', ''))
                    or not 1 <= item.get('port', 514) <= 65535
                    or item.get('protocol', 'udp') not in ('udp', 'tcp')
                    or item.get('facility', 'local0') not in
                    ('local0', 'local1', 'local2', 'local3', 'local4', 'local5', 'local6',
                     'local7', 'user', 'daemon', 'auth', 'security')):
                return 'invalid syslog options', external
            if enabled:
                notes.add('syslog configured; destination withheld')
    if not enabled:
        notes.add('alert dispatch off')
    return ', '.join(sorted(notes)), external


def expand(value, context, cwd):
    if not value or '\x00' in value or '$' in value or '%' in value:
        return None
    if value.startswith('~/'):
        return context.home / value[2:]
    if value.startswith('~'):
        return None
    candidate = Path(value)
    return candidate if candidate.is_absolute() else (cwd / candidate if cwd else None)


def option(args, key):
    for idx, arg in enumerate(args):
        if arg == key:
            return args[idx + 1] if idx + 1 < len(args) else ''
        if arg.startswith(key + '='):
            return arg[len(key) + 1:]
    return None


def json_object(message):
    try:
        parsed = json.loads(message)
    except (ValueError, RecursionError):
        return None
    return parsed if isinstance(parsed, dict) else None


def shadow_report_event(message):
    report = json_object(message)
    if not report or report.get('schema') != 'megalodon-response-run-v1' or report.get('mode') != 'shadow':
        return None
    gaps = report.get('gaps')
    if not isinstance(gaps, list) or not all(isinstance(gap, str) for gap in gaps):
        return None
    return SHADOW_GAPS if gaps else SHADOW_CLEAR


def shadow_stream_events(invocation, records):
    """Recover complete JSON objects from one invocation's single journal stream."""
    lines = []
    size = depth = 0
    for stamp_us, clock, raw_message in records:
        if not isinstance(raw_message, str):
            # A journal line split at its size limit or omitted from JSON
            # breaks the frame. Do not join the surrounding lines.
            lines.clear()
            size = depth = 0
            continue
        message = raw_message.strip()
        if not lines and not message.startswith('{'):
            continue
        size += len(message.encode('utf-8', errors='replace')) + 1
        if size > SHADOW_REPORT_LIMIT:
            lines.clear()
            size = depth = 0
            continue
        lines.append(message)
        for token in JSON_BRACKETS.findall(message):
            if token in ('{', '['):
                depth += 1
            elif token in ('}', ']'):
                depth -= 1
        if depth > 0:
            continue
        if depth == 0:
            event = shadow_report_event('\n'.join(lines))
            if event:
                yield stamp_us, clock, event, invocation, None
        lines.clear()
        size = depth = 0



def journal(scope, unit, hours):
    rows = []
    shadow_streams = defaultdict(list)
    unavailable_queries = []
    opt = '--user-unit' if scope == 'user' else '--unit'
    for lifecycle in (False, True):
        limit = SHADOW_RECORDS if unit == SHADOW_SERVICE and not lifecycle else JOURNAL_RECORDS
        # A busy watch can bury restart messages. Read a separate bounded window
        # of manager records alongside the recent application records.
        matches = ['MESSAGE_ID=' + mid for mid in
                   (STARTED, STARTING, STOPPED, FAILED, RESTART, MAIN_EXIT)] if lifecycle else []
        rc, out = command([
            '/usr/bin/journalctl', '--no-pager', '-q', '-b', f'--since=-{hours}h', '-n', str(limit),
            '-o', 'json', '--output-fields=' + JOURNAL_FIELDS, opt, unit, *matches,
        ], timeout=7)
        if rc:
            unavailable_queries.append('lifecycle' if lifecycle else 'recent-record')
            continue
        for line in out.splitlines()[:limit]:
            try:
                row = json.loads(line)
            except (ValueError, RecursionError):
                continue
            if not isinstance(row, dict):
                continue
            app_field, manager_field = (('_SYSTEMD_USER_UNIT', 'USER_UNIT') if scope == 'user'
                                        else ('_SYSTEMD_UNIT', 'UNIT'))
            if scope == 'user' and row.get('_UID') != str(UID):
                continue
            if row.get(manager_field) == unit and (
                    (scope == 'user' and row.get('_COMM') == 'systemd') or row.get('_PID') == '1'):
                role = 'manager'
            elif row.get(app_field) == unit:
                role = 'app'
            else:
                continue
            ts = number(row.get('__REALTIME_TIMESTAMP'))
            clock = number(row.get('__MONOTONIC_TIMESTAMP'))
            invocation = row.get('_SYSTEMD_INVOCATION_ID') or row.get('INVOCATION_ID')
            message = row.get('MESSAGE')
            mid = row.get('MESSAGE_ID')
            event = {
                STARTED: 'started-or-finished', STARTING: 'starting', STOPPED: 'stopped',
                FAILED: 'failed', RESTART: 'restart', MAIN_EXIT: 'main-exit',
            }.get(mid) if role == 'manager' and isinstance(mid, str) else None
            if role == 'app' and unit == SHADOW_SERVICE and not lifecycle and ts:
                trusted_invocation = row.get('_SYSTEMD_INVOCATION_ID')
                if not isinstance(trusted_invocation, str) or not re.fullmatch(r'[0-9a-f]{32}', trusted_invocation):
                    trusted_invocation = ''
                stream = row.get('_STREAM_ID')
                message_for_report = None if '_LINE_BREAK' in row else message
                if trusted_invocation and isinstance(stream, str) and re.fullmatch(r'[0-9a-f]{32}', stream):
                    shadow_streams[trusted_invocation, stream].append((ts, clock, message_for_report))
                elif (isinstance(message_for_report, str) and message_for_report.lstrip().startswith('{')
                      and len(message_for_report) <= SHADOW_REPORT_LIMIT):
                    # A complete single message doesn't need joining and can
                    # be classified without a stream ID.
                    summary = shadow_report_event(message_for_report)
                    if summary:
                        rows.append((ts, clock, summary, trusted_invocation, None))
            if role == 'app' and isinstance(message, str):
                low = message.lower()
                if unit == 'megalodon-hud.service' and 'kind must be webhook or syslog' in low:
                    event = 'HUD package rejects desktop alert kind'
                elif 'alerts unavailable:' in low:
                    event = 'alert setup error'
                elif 'traceback (most recent call last)' in low:
                    event = 'traceback'
                elif 'no module named' in low:
                    event = 'Python import error'
                elif ('trace' in low or 'ebpf' in low) and any(
                        phrase in low for phrase in ('unavailable', 'cannot', 'without', 'fallback')):
                    event = 'trace coverage reduced'
                elif low.startswith('megalodon: watching'):
                    event = 'watcher startup message'
                elif low.startswith('{') and unit != SHADOW_SERVICE:
                    parsed = json_object(message)
                    rule = parsed.get('rule_id') if parsed else None
                    if isinstance(rule, str) and re.fullmatch(r'[A-Z][A-Z0-9_]{1,63}', rule):
                        event = 'application finding'
                if event is None and any(phrase in low for phrase in (
                        'already running', 'already held', 'another instance', 'lease is held')):
                    event = 'possible ownership or lease conflict'
            status = row.get('EXIT_STATUS')
            code = int(status) if (row.get('EXIT_CODE') == 'exited' and isinstance(status, str)
                                   and re.fullmatch(r'[0-9]{1,3}', status)) else None
            if event and ts:
                rows.append((ts, clock, event, invocation if isinstance(invocation, str) else '', code))
    for (invocation, _stream), records in shadow_streams.items():
        rows.extend(shadow_stream_events(invocation, records))
    if len(unavailable_queries) == 2:
        status = 'journal evidence unavailable; recent-record and lifecycle queries unavailable'
    elif unavailable_queries:
        status = 'partial journal evidence; ' + unavailable_queries[0] + ' query unavailable'
    else:
        status = 'bounded journal evidence' if rows else 'no classified records visible'
    return sorted(set(rows), key=lambda row: row[:3]), status


def alert_settings_mode(job, args):
    if args[:2] == ['ransomware', 'watch']:
        return 'optional' if option(args, '--config') is None else 'required'
    if '--alert' in args or job == 'hud' or args[:2] == ['guardian', 'notify']:
        return 'required'
    return None


def scope_config(context, args, cwd, desktop_supported, alert_mode, wants_policy):
    if context is None:
        return ('run account or home unresolved', 'unknown', 'unknown', 'unknown')
    explicit = option(args, '--config')
    if explicit is not None:
        path = expand(explicit, context, cwd)
    else:
        path = context.home / '.config/megalodon/settings.toml'
    doc, status = config(path) if path is not None else (None, 'config path unresolved')
    if doc is not None and context.uid != UID:
        status += '; service-account access untested'
    egress, blocking = 'unknown', 'unknown'
    if alert_mode == 'optional' and status == 'missing' and context.uid == UID:
        status, egress = 'optional alert settings absent', 'none configured'
    if doc is not None:
        alert, egress = alert_preflight(doc, context, cwd, desktop_supported)
        status += '; ' + alert
        block = table(doc, 'blocking')
        if block is not None and all(type(block.get(k, default)) is bool for k, default in
                                     (('enabled', False), ('dry_run', True), ('auto_block', False))):
            blocking = ('live blocking configured' if not block.get('dry_run', True) and
                        (block.get('enabled', False) or block.get('auto_block', False))
                        else 'live blocking not selected')
        feeds = table(doc, 'feeds')
        if feeds and feeds.get('source'):
            egress = 'feed sources configured; execution unverified' if egress != 'configured' else egress
    policy = 'not required by parsed command'
    if wants_policy:
        explicit_policy = option(args, '--policy') if args[:1] == ['enforce'] else None
        path = (expand(explicit_policy, context, cwd) if explicit_policy is not None else
                context.home / '.config/megalodon/enforce.toml')
        policy_doc, info = config(path) if path is not None else (None, 'path unresolved')
        policy = info
        if policy_doc is not None:
            policy_table = table(policy_doc, 'enforce')
            value = policy_table.get('enabled', False) if policy_table is not None else None
            policy = {True: 'enabled', False: 'off in parsed policy'}.get(value) if type(value) is bool else 'invalid'
        pending = present(context.home / '.local/state/megalodon/enforced.jsonl')
        policy += f'; recovery journal {pending}; outstanding recovery unknown'
    if alert_mode is None and explicit is None:
        status = 'default settings ' + status
    return status, egress, blocking, policy


def timer_health(props, svc, clocks, interval, *, accepts_findings=True):
    if not props or props.get('LoadState') != 'loaded':
        return 'timer trigger unverified; service history is shown separately'
    if clocks is None:
        return 'timer clock unavailable; service history is shown separately'
    triggers, next_real, next_mono = clocks
    nexts = 0 < next_real < 2**63 or 0 < next_mono < 2**63
    start = number(svc.get('ExecMainStartTimestampMonotonic'))
    exit_at = number(svc.get('ExecMainExitTimestampMonotonic'))
    delta = start - triggers
    if props.get('ActiveState') != 'active' or not nexts:
        return 'timer inactive or no next elapse'
    if not triggers:
        return 'waiting; no trigger recorded this boot'
    age = time.clock_gettime(time.CLOCK_MONOTONIC) - triggers / 1_000_000
    if age < -1:
        return 'timer clock cannot be correlated with this host snapshot'
    if interval and age > interval + 180:
        return f'last trigger overdue by this audit threshold; age={age / 60:.1f} min'
    # systemd queues the service just before it records the trigger. A small
    # negative delta can occur from the order of those two timestamps.
    if not -1_000_000 <= delta <= 120_000_000 or not start:
        return 'trigger recorded; associated service start unverified'
    if exit_at >= start and svc.get('Result') == 'success' and svc.get('ExecMainCode') == '1':
        code = svc.get('ExecMainStatus')
        accepted = code == '0' or (accepts_findings and code == '1'
                                   and '1' in svc.get('SuccessExitStatus', '').split())
        if accepted:
            return 'recent trigger correlates with successful service exit ' + code
    if svc.get('ActiveState') in ('active', 'activating'):
        return 'trigger correlates with a service run still in progress'
    return 'trigger correlates with a run whose successful exit is unverified'


def service_health(row, events, changed, continuous, cutoff):
    states = [e for e in events if e[2] in ('started-or-finished', 'failed', 'stopped', 'restart')]
    last = states[-1][2] if states else ''
    restarts = sum(e[2] == 'restart' for e in events)
    recent_restarts = sum(e[2] == 'restart' and e[0] >= cutoff for e in events)
    if recent_restarts >= 2 or changed or row.get('SubState') == 'auto-restart':
        return 'RECENT RESTART INSTABILITY', restarts
    if row.get('ActiveState') == 'failed' or (not row and last == 'failed'):
        return 'FAILURE OBSERVED', restarts
    if not continuous:
        if row.get('Result') == 'success' and number(row.get('ExecMainExitTimestampMonotonic')):
            return 'latest native execution succeeded; see paired timer', restarts
        if not row and last == 'started-or-finished':
            return 'journal records successful oneshot activation; trigger attribution unverified', restarts
        return 'successful execution unverified', restarts
    current = row.get('InvocationID')
    app = [e for e in events if e[2] in ('watcher startup message', 'application finding')]
    if row.get('ActiveState') == 'active' and row.get('SubState') == 'running' and number(row.get('MainPID')):
        matched = [e for e in app if e[3] and e[3] == current]
        if any(e[2] == 'application finding' for e in matched):
            return 'LIVE; current invocation produced findings', restarts
        if matched:
            return 'LIVE; startup witnessed, sensor coverage unverified', restarts
        return 'PROCESS RUNNING; application coverage unverified', restarts
    if row:
        return 'CONTINUOUS SERVICE NOT RUNNING', restarts
    if last in ('stopped', 'restart'):
        return 'journal shows stop/restart; current state unverified', restarts
    if app and (not states or app[-1][0] >= states[-1][0]):
        return 'journal shows watcher activity; current process state unverified', restarts
    if last == 'started-or-finished':
        return 'service start recorded; monitoring unverified', restarts
    return 'continuous monitoring unverified', restarts


def expected_command(job):
    if job in COMMAND_OVERRIDES:
        return COMMAND_OVERRIDES[job]
    if job in LIVE:
        return job, 'watch'
    if job in INTERVAL:
        return job, 'check'
    return ()


def plan_risk(job, args, config_result, known, scope):
    _, egress, blocking, policy = config_result
    risks = []
    if job in EGRESS or args[:2] in (['heartbeat', 'send'], ['timeline', 'push'], ['evidence', 'push']):
        risks.append('external transmission command')
    if alert_settings_mode(job, args):
        if egress == 'configured':
            risks.append('external alert transport configured')
        elif egress != 'none configured':
            risks.append('egress settings unresolved')
    if job == 'enforce' or '--respond' in args or args[:2] in (['enforce', 'run'], ['enforce', 'expire']):
        risks.append('host response/recovery command (' + policy + ')')
    if blocking == 'live blocking configured':
        risks.append(blocking)
    if job in {'container-escapes', 'commands'} or (scope == 'system' and any(
            flag in args for flag in ('--trace-execs', '--trace-connects'))):
        risks.append('privileged capture capability')
    expected = expected_command(job)
    if not known or not expected or tuple(args[:len(expected)]) != expected:
        risks.append('custom command requires review')
    return risks


def inspect_scopes(scopes, hours, sample_seconds):
    snapshots = {}
    with ThreadPoolExecutor(max_workers=8) as work:
        scope_futures = {scope: work.submit(inventory, scope) for scope in scopes}
        for scope, request in scope_futures.items():
            files, links, names, bus, cut = request.result()
            snapshots[scope] = (files, links, names, bus, cut,
                                work.submit(properties, scope, names) if bus else None)
        first = {scope: entry[-1].result() if entry[-1] else {}
                 for scope, entry in snapshots.items()}
        journal_futures = {(scope, name): work.submit(journal, scope, name, hours)
                           for scope, entry in snapshots.items() for name in entry[2]}
        if any(first.values()) and sample_seconds:
            time.sleep(sample_seconds)
            queries = {scope: work.submit(properties, scope, entry[2])
                       for scope, entry in snapshots.items() if first[scope]}
            second = {scope: request.result() for scope, request in queries.items()}
        else:
            second = first
        logs = {key: request.result() for key, request in journal_futures.items()}
        clock_futures = {(scope, name): work.submit(timer_clocks, scope, name)
                         for scope in scopes for name, row in (second.get(scope) or first[scope]).items()
                         if name.endswith('.timer') and row.get('LoadState') == 'loaded'}
        clocks = {key: request.result() for key, request in clock_futures.items()}
    return snapshots, first, second, logs, clocks


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--scope', choices=('both', 'system', 'user'), default='both')
    parser.add_argument('--hours', type=int, choices=range(1, 73), metavar='1-72', default=36)
    parser.add_argument('--sample-seconds', type=int, choices=range(0, 61), metavar='0-60', default=12)
    opts = parser.parse_args()
    if UID == 0:
        print('Run this diagnostic as the desktop user. This audit never elevates privileges.')
        return 2
    for line in (read_regular(Path('/etc/passwd'))[0] or b'').decode(errors='replace').splitlines():
        parts = line.split(':')
        if len(parts) == 7 and parts[2].isdigit() and parts[5].startswith('/'):
            identity = Context(parts[0], int(parts[2]), Path(parts[5]))
            ACCOUNTS[parts[0]] = ACCOUNTS[parts[2]] = identity
    scopes = ('system', 'user') if opts.scope == 'both' else (opts.scope,)
    now = time.time()
    cutoff = int((now - 600) * 1_000_000)
    snapshots, first, second, logs, clocks = inspect_scopes(scopes, opts.hours, opts.sample_seconds)
    print(f'MEGALODON service health | collected {stamp(int(now * 1_000_000))}')
    print(f'Current-boot journal, last {opts.hours}h; up to {JOURNAL_RECORDS} recent and '
          f'{JOURNAL_RECORDS} lifecycle records per unit, with {SHADOW_RECORDS} recent records for shadow reports.')
    print('Settings and journal messages are summarized. Secret files are checked by metadata only.')
    print('Timer threshold: scheduled interval plus 180s. Recent restart window: 10 minutes.')
    print('Stage 0 conclusions apply to inspected MEGALODON units; host-wide isolation requires separate evidence.')
    for unit, override in (('ollama', 'zz-megalodon-local'), ('suricata', 'zz-megalodon-passive')):
        path = Path(f'/etc/systemd/system/{unit}.service.d/{override}.conf')
        if present(path) == 'present':
            print(f'Related host service override present for {unit}.service; effective scope unverified.')
    revisions, configs, action = {}, {}, defaultdict(set)
    aliases = {}
    if len(scopes) == 2:
        duplicates = set(snapshots['system'][2]) & set(snapshots['user'][2])
        if duplicates:
            print('Same unit names across scopes (check for duplicate coverage): ' + ', '.join(sorted(duplicates)))
    egress_units = []
    for scope in scopes:
        files, links, names, bus, cut, _ = snapshots[scope]
        print(f'\n[{scope}] systemd manager: ' + ('reachable' if bus else 'unavailable; using on-disk and journal evidence'))
        print(f'  Inventory: {sum(name.endswith(".service") for name in names)} services, '
              f'{sum(name.endswith(".timer") for name in names)} timers; '
              f'{len(set(names) & links)} units with activation links.')
        if bus and first[scope] and not second.get(scope):
            print('  Second systemd snapshot unavailable; restart-count delta unverified.')
        if cut:
            print('  Inventory truncated after 70 units.')
            action['Resolve incomplete inventory'].add(scope)
        if not names:
            print('  No matching units found in visible paths or manager.')
        roots = directories(scope)
        rows = second.get(scope) or first[scope]
        for name in names:
            job, extension = name[len('megalodon-'):].rsplit('.', 1)
            if job in EGRESS:
                egress_units.append(f'{scope}/{name}')
            manager = rows.get(name, {})
            row = manager if manager.get('LoadState') == 'loaded' else {}
            winning = files[name][0] if files[name] else None
            loaded = row.get('FragmentPath', '')
            fragment = Path(loaded) if loaded.startswith('/') else winning
            try:
                fields, drops, generated = disk_unit(fragment, name, roots)
            except (OSError, ValueError, RecursionError):
                fields, drops, generated = {}, True, False
            effective_uncertain = drops or bool(row.get('DropInPaths')) or row.get('NeedDaemonReload') == 'yes'
            events, journal_status = logs[(scope, name)]
            state = manager.get('UnitFileState') or ('activation link on disk' if name in links else 'no activation link found')
            active = (row.get('ActiveState', '?') + '/' + row.get('SubState', '?')) if row else 'manager state unknown'
            if manager.get('LoadState') in ('masked', 'bad-setting', 'error'):
                active = 'load state ' + manager['LoadState']
                action['Review unusable or masked definitions'].add(f'{scope}/{name}')
            print(f'  {name} | {state} | {active}')
            print(f'    Journal: {journal_status}.')
            if fragment:
                print(f'    Fragment {safe_path(fragment)}' + (' (effective definition requires review)' if effective_uncertain else ''))
            if len(files[name]) > 1 or effective_uncertain:
                action['Compare live fragment and overrides before any edit'].add(f'{scope}/{name}')
            if extension == 'timer':
                if job in RETIRED:
                    print('    Legacy timer shape for a current continuous watch. Review custom scheduling before removal.')
                    action['Review retirement of obsolete timers'].add(f'{scope}/{name}')
                targets = row.get('Triggers', '').split() or fields.get(('Timer', 'Unit'), [])
                target = targets[0] if len(targets) == 1 else name.removesuffix('.timer') + '.service'
                if not NAME.fullmatch(target) or target not in names or len(targets) > 1:
                    print('    Timer target missing, outside inventory, or ambiguous.')
                    action['Verify timer target and successful execution'].add(f'{scope}/{name}')
                    continue
                clock = clocks.get((scope, name))
                tr = timer_health(row, rows.get(target, {}), clock, INTERVAL.get(job),
                                  accepts_findings=target != 'megalodon-enforce.service')
                if clock:
                    print('    Next calendar elapse (UTC): ' + stamp(clock[1]))
                print(f'    {target} | {tr}')
                if not tr.startswith('recent trigger correlates'):
                    action['Verify timer target and successful execution'].add(f'{scope}/{name}')
                continue
            if job == 'enforce' and ('1' in row.get('SuccessExitStatus', '').split() or
                                     '1' in ' '.join(fields.get(('Service', 'SuccessExitStatus'), [])).split()):
                print('    Legacy enforcement success status would hide failure exit 1.')
                action['Review incorrect enforcement exit semantics'].add(f'{scope}/{name}')
            if job in INTERVAL and name.removesuffix('.service') + '.timer' not in names:
                action['Check missing timer or intentional manual-only service'].add(f'{scope}/{name}')
            commands = fields.get(('Service', 'ExecStart'), [])
            argv = words(commands[0]) if len(commands) == 1 else []
            # The manager's argv[] rendering is unescaped. Compare to the
            # simple generated form, but do not guess if a custom launch differs.
            loaded_exec = row.get('ExecStart', '')
            rendered = re.findall(r'argv\[\]=(.*?) ; (?:ignore_errors|flags)=', loaded_exec)
            disk_argv = ' '.join(argv).replace('%%', '%').replace('$$', '$').replace('\\\\', '\\')
            if row and (not argv or rendered != [disk_argv]):
                effective_uncertain = True
                print('    Loaded executable could not be matched to the on-disk command.')
                action['Compare live fragment and overrides before any edit'].add(f'{scope}/{name}')
            exe, search, args, known = launcher(argv)
            hooks = any(fields.get(('Service', 'Exec' + part))
                        for part in ('Condition', 'StartPre', 'StartPost', 'Reload', 'Stop', 'StopPost'))
            if hooks:
                print('    Additional executable hooks present; review their effects before acceptance.')
                action['Review active or configured Stage 0 conflicts before restoring coverage'].add(
                    f'{scope}/{name}')
            service = fields.get(('Service', 'User'), [''])[-1]
            account_name = row.get('User', service)
            dynamic = row.get('DynamicUser') == 'yes' or fields.get(('Service', 'DynamicUser')) == ['yes']
            context = None if dynamic else account(scope, account_name)
            start = argv[0].lstrip('-@:+!') if argv else ''
            path = Path(exe) if exe.startswith('/') else Path(shutil.which(exe, path='/usr/bin:/bin') or '/dev/null')
            detail = f'executable {safe_path(path)}' if path != Path('/dev/null') and known else 'launcher path unresolved or withheld'
            if start and start != exe and Path(start).name == 'env':
                detail += f' via {safe_path(start)}'
            if path != Path('/dev/null') and not os.access(path, os.X_OK):
                detail += ' (not executable from audit account)'
                action['Resolve missing or inaccessible launchers'].add(f'{scope}/{name}')
            print(f'    Account {context.label if context else "unresolved"} [{context.uid if context else "?"}] | {detail}')
            old_count = first[scope].get(name, {}).get('NRestarts', '')
            new_count = row.get('NRestarts', '')
            changed = (opts.sample_seconds > 0 and bool(second.get(scope)) and bool(old_count and new_count)
                       and number(new_count) > number(old_count))
            declared_type = row.get('Type') or fields.get(('Service', 'Type'), [''])[-1]
            continuous = declared_type != 'oneshot' if declared_type else job not in INTERVAL
            if job in RETIRED and known and args[:2] == [job, 'check']:
                print('    Legacy one-shot command for a current continuous watch.')
                action['Review legacy watch command'].add(f'{scope}/{name}')
            health, restart_logs = service_health(row, events, changed, continuous, cutoff)
            status = row.get('ExecMainStatus', '')
            result = row.get('Result', '')
            restart = row.get('RestartUSec', '') or ' '.join(fields.get(('Service', 'RestartSec'), []))
            print(f'    {health} | NRestarts {old_count or "?"} -> {new_count or "?"}'
                  f' | journal restart samples {restart_logs}'
                  + (f' | restart delay {restart}' if re.fullmatch(r'[0-9a-z. ]{1,25}', restart) else '')
                  + (f' | exit/status {status}' if re.fullmatch(r'[0-9]{1,4}', status) else '')
                  + (f' | result {result}' if re.fullmatch(r'[a-z-]{1,30}', result) else ''))
            if row and number(row.get('MainPID')):
                try:
                    image = os.readlink(f'/proc/{number(row["MainPID"])}/exe')
                    print(f'    Live PID {number(row["MainPID"])} | process image {safe_path(image)}')
                except OSError:
                    print(f'    Live PID {number(row["MainPID"])} | process image inaccessible')
            evidence = Counter(e[2] for e in events)
            if events:
                tail = events[-1]
                print(f'    Journal last classified event {stamp(tail[0])} ({tail[2]})'
                      + (f' | sampled exit {tail[4]}' if tail[4] is not None else ''))
                for kind in ('restart', 'main-exit'):
                    latest = next((event for event in reversed(events) if event[2] == kind), None)
                    if latest:
                        code = f' | sampled exit {latest[4]}' if latest[4] is not None else ''
                        print(f'    Last journal {kind}: {stamp(latest[0])}{code}')
                issues = ('alert setup error', 'HUD package rejects desktop alert kind', 'Python import error', 'traceback',
                          'trace coverage reduced', 'possible ownership or lease conflict')
                for issue in issues:
                    dates = [item[0] for item in events if item[2] == issue]
                    if dates:
                        print(f'    {issue}: {evidence[issue]} sampled; latest {stamp(max(dates))}')
            if health in ('RECENT RESTART INSTABILITY', 'FAILURE OBSERVED', 'CONTINUOUS SERVICE NOT RUNNING'):
                action['Diagnose failed, unstable, or stopped services'].add(f'{scope}/{name}')
            if continuous and 'LIVE; current invocation produced findings' != health:
                action['Verify live sensor coverage'].add(f'{scope}/{name}')
            if job == 'report':
                print('    Report rendering; no sensor invoked by this job.')
            if job == 'respond':
                latest = next((entry for entry in reversed(events) if entry[2] in (SHADOW_GAPS, SHADOW_CLEAR)), None)
                if latest:
                    print(f'    Latest complete sampled shadow report {stamp(latest[0])}: {latest[2]}.')
                    if latest[2] == SHADOW_GAPS:
                        action['Review sources with reported shadow coverage gaps'].add(f'{scope}/{name}')
                else:
                    print('    Shadow coverage unverified: no complete validated report visible.')
                if context:
                    policy_file = option(args, '--policy')
                    policy_path = (expand(policy_file, context, Path('/')) if policy_file is not None else
                                   context.home / '.config/megalodon/response-policy.toml')
                    document, policy_status = config(policy_path) if policy_path else (None, 'unresolved')
                    if document is not None:
                        response = table(document, 'response')
                        sources = table(response, 'sources') if response is not None else None
                        audit = sources.get('audit_db', 'data/megalodon.db') if sources is not None else None
                        if audit == 'managed':
                            policy_status = 'managed evidence selected; sealed-segment coverage unverified'
                        elif isinstance(audit, str) and audit:
                            if audit.startswith('/'):
                                policy_status = 'absolute SQLite input ' + present(Path(audit))
                            else:
                                policy_status = 'relative SQLite path; check working directory and evidence alignment'
                        elif audit == '':
                            policy_status = 'network source is disabled'
                        else:
                            policy_status = 'network source settings unverified'
                    print(f'    Shadow network input: {policy_status}.')
                    if policy_status == 'absolute SQLite input missing':
                        action['Verify alignment with the HUD managed evidence before changing shadow policy'].add(
                            f'{scope}/{name}')
            search_roots = []
            for raw_item in search.split(os.pathsep) if search else []:
                item = raw_item.replace('%%', '%').replace('$$', '$').replace('\\\\', '\\')
                if item.startswith('/') and present(Path(item) / 'megalodon/__main__.py') == 'present':
                    search_roots.append(Path(item))
            location = path
            source = None
            if len(search_roots) == 1 and len(search.split(os.pathsep)) == 1:
                source = search_roots[0]
                identity = ('checkout', str(source))
                if identity not in revisions:
                    revisions[identity] = checkout(source)
                evidence_line = revisions[identity]
            else:
                if path.name == 'megalodon' and path != Path('/dev/null'):
                    data, _ = read_regular(path.resolve(), 64 * 1024)
                    if data:
                        shebang = data.split(b'\n', 1)[0].decode('utf-8', errors='replace')
                        match = re.fullmatch(r'#!(/[^\s]+/python(?:3(?:\.\d+)?)?)', shebang)
                        if match:
                            location = Path(match[1])
                identity = ('package', str(location))
                if identity not in revisions:
                    revisions[identity] = package(location)
                evidence_line = revisions[identity]
                if known and generated and 'unresolved' in evidence_line:
                    action['Verify module import provenance and explicit checkout path'].add(f'{scope}/{name}')
            aliases.setdefault(identity, f'R{len(aliases) + 1}')
            print(f'    Runtime target {aliases[identity]}' + (' (on-disk attribution only)' if not row or effective_uncertain else ''))
            if source:
                if context and context.uid == 0 and owner(source) not in (None, 0):
                    print('    Root unit points to a checkout owned by an unprivileged account.')
                    action['Review executable trust for root units'].add(f'{scope}/{name}')
                alert_impl = source / 'megalodon/alerts.py'
            else:
                installs = sorted((location.parent.parent / 'lib').glob('python*/site-packages/megalodon/alerts.py'))[:2]
                alert_impl = installs[0] if len(installs) == 1 else None
            alert_code, _ = read_regular(alert_impl) if alert_impl else (None, '')
            desktop = (b'NOTIFY_SEND' in alert_code and b'desktop_target' in alert_code) if alert_code is not None else None
            cwd_setting = row.get('WorkingDirectory') or (fields.get(('Service', 'WorkingDirectory'), [''])[-1])
            cwd = (expand(cwd_setting, context, None) if context and cwd_setting else
                   (context.home if context and scope == 'user' else Path('/')))
            env_text = ' '.join(fields.get(('Service', 'Environment'), [])) + ' ' + row.get('Environment', '')
            custom_env = (bool(re.search(r'(?:^|\s|")(?:HOME|PYTHONPATH|PYTHONHOME)=', env_text))
                          or bool(row.get('EnvironmentFiles')) or bool(fields.get(('Service', 'EnvironmentFile')))
                          or any(word.startswith(('HOME=', 'PYTHONHOME=')) for word in argv[1:]))
            if custom_env or effective_uncertain:
                print('    Environment or override review needed before attributing account settings and package.')
                action['Resolve effective settings and interpreter selection'].add(f'{scope}/{name}')
            alert_mode = alert_settings_mode(job, args)
            wants_policy = '--respond' in args or job == 'enforce' or args[:1] == ['enforce']
            key = (context, option(args, '--config'), cwd,
                   desktop, alert_mode, wants_policy,
                   option(args, '--policy') if args[:1] == ['enforce'] else None)
            if key not in configs:
                configs[key] = scope_config(context, args, cwd, desktop, alert_mode, wants_policy)
            assessment = configs[key]
            if alert_mode or wants_policy:
                print(f'    Settings: {assessment[0]}')
            status = assessment[0]
            alert_problem = any(word in status for word in ('missing', 'unavailable', 'invalid', 'unsupported',
                                                               'refused', 'failed', 'unreadable', 'unresolved',
                                                               'nonregular', 'oversized'))
            if alert_mode and alert_problem:
                action['Review service-account alert settings without copying credentials'].add(f'{scope}/{name}')
            if context and job in BASELINE:
                baseline = present(context.home / '.config/megalodon' / BASELINE[job])
                print(f'    Default baseline or policy metadata: {baseline}')
                if baseline != 'present':
                    action['Verify baseline or policy for the actual run account'].add(f'{scope}/{name}')
            risks = plan_risk(job, args, assessment, known, scope)
            if (effective_uncertain or custom_env) and (alert_mode or wants_policy):
                risks.append('effective configuration unverified')
            if row and row.get('PrivateNetwork') == 'yes':
                print('    Manager reports PrivateNetwork=yes; other egress paths remain unverified.')
            if risks:
                print('    Stage 0 review: ' + '; '.join(risks))
                if row.get('ActiveState') in ('active', 'activating') or name in links or state in ACTIVE_LINK:
                    action['Review active or configured Stage 0 conflicts before restoring coverage'].add(
                        f'{scope}/{name}')
    print('\nDedicated external transport jobs in inventory: ' +
          (', '.join(egress_units) if egress_units else 'none found by name in inspected scopes'))
    print('Runtime identities (disk or package declarations, not loaded-byte attestations)')
    for key, label in aliases.items():
        print(f'  {label} {safe_path(key[1])} | {revisions[key]}')
    print('\nCorrection queue for review')
    for finding, units in sorted(action.items()):
        print(f'  {finding}: {", ".join(sorted(units))}')
    print('Stage 0 acceptance remains HOLD until effective commands, service accounts, coverage, and isolation are witnessed.')
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except BrokenPipeError:
        raise SystemExit(0) from None
    except KeyboardInterrupt:
        raise SystemExit(130) from None
    except (OSError, ValueError, RuntimeError, KeyError, TypeError, AttributeError):
        print('Diagnostic could not complete. No raw exception or configuration data was emitted.')
        raise SystemExit(2) from None
