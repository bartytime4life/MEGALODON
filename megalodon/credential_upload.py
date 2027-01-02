"""Read, then sent: one process opening passwords it has no business with, and then connecting out; or two programs
that work together, one reading and the other connecting: a program and the one that started it, or a pipeline.

A password stealer does both within seconds. The credential watch sees the first half and the egress watch the
second, in two separate jobs. This lets the egress watch learn what the credential watch saw.

Each watch keeps one small file of its own in a folder only its account can read. The credential watch lists there the
processes that opened a credential file they are not expected to read: process ID, start time, program, and the files'
paths, never their contents. The egress watch keeps an empty one, which says that it is running. A file names its
writer, so a watch that stopped, however it stopped, is not taken for one that saw nothing.
"""
from __future__ import annotations

from collections import OrderedDict
import json
import os
from pathlib import Path
import stat
import tempfile
import time

from .process_network import TEMPORARY, _program_kind, runs

SCHEMA = 'megalodon-credential-reads-v1'
DEFAULT_FOLDER = '~/.local/state/megalodon/credential-reads'
RULE = 'CREDENTIAL_THEN_UPLOAD'
WINDOW_SECONDS = 600
MAX_PROCESSES = 1024
MAX_FILES = 20
MAX_BYTES = 4 * 1024 * 1024
MAX_WRITERS = 64
MAX_PIPES = 16
MAX_FILTERS = 4096
TOGETHER = 10       # clock ticks (a tenth of a second) in which a shell has started every program of one pipeline
KINDS = ('credentials', 'egress')

# Services that password stealers are reported to send to, and that also take uploads from anyone. Ordinary people use
# them too: a name here only raises the severity of a process that already read passwords it should not have.
# Discord webhooks, gofile.io and catbox.moe: https://threatmon.io/amcastealer-chrome-app-bound-encryption-bypass/
#   (discordapp.com is Discord's older name for the same service).
# The one name all Telegram bots are reached by: https://core.telegram.org/bots/api
UPLOAD_SERVICES = ('discord.com', 'discordapp.com', 'api.telegram.org', 'gofile.io', 'catbox.moe')


def upload_service(names):
    """The first of a connection's names that is a listed service, or below one; None when none is."""
    for name in names or ():
        plain = str(name).lower().rstrip('.')
        if any(plain == service or plain.endswith('.' + service) for service in UPLOAD_SERVICES):
            return plain
    return None


def _boot():
    try:
        return Path('/proc/sys/kernel/random/boot_id').read_text('ascii').strip()
    except (OSError, UnicodeDecodeError):
        return ''


def _start(pid):
    try:
        text = Path('/proc', str(pid), 'stat').read_text('utf-8', 'replace')
        return int(text[text.rindex(')') + 2:].split()[19])
    except (OSError, ValueError, IndexError):
        return None


def _parent(pid):
    try:
        text = Path('/proc', str(pid), 'stat').read_text('utf-8', 'replace')
        return int(text[text.rindex(')') + 2:].split()[1])
    except (OSError, ValueError, IndexError):
        return None


def pipe(pid, number):
    """The pipe a process has open as this descriptor, by its inode: 0 when it is something else, None when it cannot
    be read. Node gives the programs it runs a socket for a pipe."""
    try:
        target = os.readlink(f'/proc/{pid}/fd/{number}')
    except OSError:
        return None
    return int(target.partition('[')[2][:-1]) if target.startswith(('pipe:[', 'socket:[')) else 0


def _running(pid):
    """(its program, whether it is a shell that was given its commands as text), or (None, False)."""
    try:
        path = os.readlink(f'/proc/{pid}/exe').removesuffix(' (deleted)')
        with open(f'/proc/{pid}/cmdline', 'rb') as handle:
            argv = [a.decode('utf-8', 'replace') for a in handle.read(4096).split(b'\0') if a]
    except OSError:
        return None, False
    return path, helper(path, argv)


def helper(path, argv):
    """Whether this is a shell that was given its commands as text, as Node, Python and others run a command."""
    return _program_kind(path, '') == 'shell' and (runs(path, argv) or (None,))[0] == 'code'


def _older(pid, start):
    """[pid, its start time] when that process can be the parent of one that started at `start`, or None: an ID used
    again belongs to a later process, and process 1 adopts everyone's orphans."""
    since = _start(pid) if pid and pid > 1 else None
    return [pid, since] if since is not None and start is not None and since <= start else None


def family(pid, start, info=None):
    """What ties a process to others, from /proc while it runs and, for one already gone, as its program started:

    * parent: [process ID, start time] of the process that started it, and parent_program, what that one ran;
    * above, above_program: the same one step up, when the parent is only the `sh -c TEXT` through which Node, Python
      and others run a command;
    * stdin, stdout: its pipes, as `pipe` gives them, and inherited, when its parent reads from the same one."""
    info = info or {}
    parent, stdin, stdout = _parent(pid), pipe(pid, 0), pipe(pid, 1)
    gone = _start(pid) != start         # or another process with this ID by now
    if gone:
        parent, stdin, stdout = (info.get('traced') or {}).get('parent'), None, None
    stdin, stdout = info.get('stdin') if stdin is None else stdin, info.get('stdout') if stdout is None else stdout
    found = dict(parent=_older(parent, start), parent_program=None, above=None, above_program=None, stdin=stdin,
                 stdout=stdout, inherited=False)
    if gone and info.get('elders'):     # as the exec trace saw them start: a helper shell is gone with its command
        return dict(found, **info['elders'])
    if found['parent']:
        program, through = _running(parent)
        # A shell can turn into its last command (`sh -c 'tar ...; curl ...'` ends as curl, which started no tar):
        # the exec trace knows what the parent was when it started this one.
        found.update(parent_program=info.get('parent_program') or program,
                     inherited=bool(stdin) and pipe(parent, 0) == stdin)
        if through:
            found['above'] = _older(_parent(parent), found['parent'][1])
            found['above_program'] = _running(found['above'][0])[0] if found['above'] else None
    return found


class Notes:
    """One running watch's own file: what it saw (the credential watch), or only that it runs (the egress watch)."""

    def __init__(self, kind, folder=DEFAULT_FOLDER, *, clock=time.monotonic):
        self.kind, self.clock = kind, clock
        self.folder = Path(folder).expanduser()
        self.path = self.folder / f'{kind}-{os.getpid()}.json'
        self.processes: OrderedDict = OrderedDict()
        self.filters: OrderedDict = OrderedDict()       # the pipe a program reads from -> the one it writes to
        self.written = float('-inf')        # when the file last carried every read noted so far
        self.start, self.boot, self.error = _start(os.getpid()), _boot(), None
        try:
            self.folder.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            self.folder.mkdir(exist_ok=True, mode=0o700)
            self._clean()
        except OSError as exc:
            self.error = exc.strerror or str(exc)
        self._write()

    def _clean(self):
        """Remove the files of watches that ended longer ago than what they saw still counts."""
        for path in self.folder.iterdir():
            kind, _, pid = path.name.removesuffix('.json').partition('-')
            if kind in KINDS and pid.isdigit() and not Path('/proc', pid).exists() \
                    and time.time() - path.lstat().st_mtime > WINDOW_SECONDS:
                path.unlink(missing_ok=True)

    def started(self, info):
        """Note the pipes of a program as it starts: in `tar | gzip | curl`, gzip carries on what tar writes."""
        source, target = info.get('stdin'), info.get('stdout')
        if not source or not target:
            return
        self.filters[source] = target
        self.filters.move_to_end(source)
        while len(self.filters) > MAX_FILTERS:
            self.filters.popitem(last=False)
        changed = [self._follow(entry['pipes']) for entry in self.processes.values() if source in (entry['pipes'] or ())]
        if any(changed):
            self._write()

    def _follow(self, pipes):
        """Add the pipes that what was written to the last of these goes on into."""
        before = len(pipes)
        while len(pipes) < MAX_PIPES and self.filters.get(pipes[-1], pipes[-1]) not in pipes:
            pipes.append(self.filters[pipes[-1]])
        return len(pipes) > before

    def add(self, pid, start, program, path, category, dropped, now, info=None):
        """Note one unexpected read. `now` is the system's monotonic clock, which both watches share."""
        if start is None:
            return                          # without its start time, a process cannot be told from a later one
        key, known = (pid, start), True
        entry = self.processes.pop(key, None)
        if entry is None or now - entry['last'] > WINDOW_SECONDS:
            known = False                   # an earlier read too old to count does not reach over the gap to this one
            entry = dict(pid=pid, start=start, program=program, dropped=dropped, first=now, last=now,
                         categories=[], files=[], **self._ties(pid, start, info))
        fresh = not known or now - self.written >= 1.0
        entry['last'] = now
        entry['dropped'] = entry['dropped'] or dropped
        for name, value, limit in (('categories', category, MAX_FILES), ('files', path, MAX_FILES)):
            if value not in entry[name] and len(entry[name]) < limit:
                entry[name].append(value)
                fresh = True
        self.processes[key] = entry
        while len(self.processes) > MAX_PROCESSES or now - next(iter(self.processes.values()))['last'] > WINDOW_SECONDS:
            self.processes.popitem(last=False)
        if fresh:
            self.written = now
            self._write()

    def _ties(self, pid, start, info):
        seen = family(pid, start, info)
        pipes = None if seen['stdout'] is None else [seen['stdout']] if seen['stdout'] else []
        if pipes:
            self._follow(pipes)
        info = info or {}
        # A shell with nothing to run is a terminal: what is typed in it later is not the work of what it read.
        terminal = _program_kind(info.get('path') or '', '') == 'shell' and runs(
            info['path'], info.get('argv') or []) in (None, (None, None))
        return dict(parent=seen['parent'], parent_program=seen.get('parent_program'), above=seen.get('above'),
                    above_program=seen.get('above_program'), pipes=pipes, terminal=terminal,
                    executable=info.get('path') or '')

    def _write(self):
        value = dict(schema=SCHEMA, kind=self.kind, pid=os.getpid(), start=self.start, boot=self.boot,
                     processes=list(self.processes.values()))
        try:
            handle, temporary = tempfile.mkstemp(prefix='.notes-', dir=self.folder)
            try:
                with os.fdopen(handle, 'w', encoding='utf-8') as out:
                    json.dump(value, out, separators=(',', ':'))
                os.replace(temporary, self.path)
            except BaseException:
                os.unlink(temporary)
                raise
        except OSError as exc:
            self.error = exc.strerror or str(exc)
        else:
            self.error = None


def _valid(value, boot):
    """The processes one file lists, or None when it is not such a file, or is from before the last restart."""
    if type(value) is not dict or value.get('schema') != SCHEMA or value.get('kind') not in KINDS \
            or value.get('boot') != boot or type(value.get('pid')) is not int \
            or type(value.get('start', '')) not in (int, type(None)) \
            or type(value.get('processes')) is not list or len(value['processes']) > MAX_PROCESSES:
        return None
    for entry in value['processes']:
        if type(entry) is not dict or type(entry.get('pid')) is not int or type(entry.get('start')) is not int \
                or type(entry.get('program')) is not str or type(entry.get('dropped')) is not bool \
                or not all(type(entry.get(k)) in (int, float) for k in ('first', 'last')) \
                or not all(type(entry.get(k)) is list and all(type(v) is str for v in entry[k])
                           for k in ('categories', 'files')) or not _valid_ties(entry):
            return None
    return value['processes']


def _valid_ties(entry):
    """Whether what ties a reader to other processes has its form. A watch of an older version writes none of it."""
    pipes = entry.get('pipes')
    return (all(v is None or (type(v) is list and [type(n) for n in v] == [int, int])
                for v in (entry.get('parent'), entry.get('above')))
            and all(type(entry.get(k)) in (str, type(None)) for k in ('parent_program', 'above_program'))
            and (pipes is None or (type(pipes) is list and len(pipes) <= MAX_PIPES and all(type(v) is int for v in pipes)))
            and type(entry.get('terminal', False)) is bool and type(entry.get('executable', '')) is str)


class Seen:
    """What the watches running now, and those that ended within ten minutes, have noted. Files are read again only
    when they changed."""

    def __init__(self, folder=DEFAULT_FOLDER):
        self.folder, self.boot, self.cache = Path(folder).expanduser(), _boot(), {}
        self.running, self.unread = set(), []

    def read(self):
        """{(pid, start): what that process opened}. `running` then says which watches run, and `unread` which files
        could not be read."""
        found, cache, self.running, self.unread = {}, {}, set(), []
        try:
            names = sorted(e.name for e in os.scandir(self.folder)
                           if e.name.endswith('.json') and not e.name.startswith('.'))
        except FileNotFoundError:
            names = []
        except OSError as exc:
            names, self.unread = [], [f'{self.folder}: {exc.strerror}']
        for name in names[:MAX_WRITERS]:
            value = self._load(name, cache)
            if value is None:
                continue
            if value['start'] is not None and _start(value['pid']) == value['start']:
                self.running.add(value['kind'])
            for entry in value['processes']:
                found[(entry['pid'], entry['start'])] = entry
        self.cache = cache
        return found

    def _load(self, name, cache):
        path = self.folder / name
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        except FileNotFoundError:
            return None
        except OSError as exc:
            self.unread.append(f'{path}: {exc.strerror}')
            return None
        with os.fdopen(fd, 'rb') as stream:
            info = os.fstat(fd)
            key = (info.st_ino, info.st_mtime_ns, info.st_size)
            if name in self.cache and self.cache[name][0] == key:
                cache[name] = self.cache[name]
                return cache[name][1]
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077 \
                    or info.st_size > MAX_BYTES:
                self.unread.append(f'{path}: not a private file of this account')
                return None
            try:
                value = json.loads(stream.read(MAX_BYTES + 1))
            except (ValueError, RecursionError):
                value = None
        if _valid(value, self.boot) is None:
            if type(value) is not dict or value.get('boot') == self.boot:
                self.unread.append(f'{path}: not in the expected form')
            value = None
        cache[name] = (key, value)
        return value

    def missing(self, kind):
        """Why nothing can be said about the other half, or None while the watch of `kind` runs. Call after read()."""
        if self.unread:
            return f'what the other watch saw could not be read ({"; ".join(self.unread[:3])})'
        if kind in self.running:
            return None
        return dict(credentials='the credential watch is not running (megalodon credentials watch)',
                    egress='the egress watch is not running (megalodon egress watch)')[kind]


def joined(read, alive_at):
    """Whether a connection still open at `alive_at` could carry what the process read: not one closed before the
    first read, and not one more than ten minutes after the last."""
    return read['first'] <= alive_at <= read['last'] + WINDOW_SECONDS


class Related:
    """The readers a sending process may work with. Two programs are never joined for sharing a terminal, a login, an
    account or only the program that started them."""

    def __init__(self, opened):
        self.opened, self.pipes, self.children, self.below = opened, {}, {}, {}
        for read in opened.values():
            for number in read.get('pipes') or ():
                self.pipes.setdefault(number, []).append(read)
            if read.get('parent'):
                self.children.setdefault(tuple(read['parent']), []).append(read)
            # Through a helper shell only when what it printed was caught: npm starts a project's own scripts through
            # one too, and has its own connections.
            if read.get('above') and read.get('pipes'):
                self.below.setdefault(tuple(read['above']), []).append(read)

    def find(self, connection, alive_at):
        """(what one process read, how the process of this connection is tied to it), or None."""
        ties, me = connection.get('family') or {}, (connection['pid'], connection['start'])
        found = [(read, 'pipeline') for read in self.pipes.get(ties.get('stdin'), ())]
        for who in ('parent', 'above'):
            reader = self.opened.get(tuple(ties.get(who) or ()))
            if reader is not None and not reader.get('terminal') \
                    and ties.get(who + '_program') == reader.get('executable'):
                found.append((reader, 'started by it'))
        for who, reads in (('parent', self.children), ('above', self.below)):
            found += [(read, 'started it') for read in reads.get(me, ())
                      if read.get(who + '_program') == connection.get('executable')]
        if ties.get('parent') and ties.get('stdin') and not ties.get('inherited'):
            # The reader was gone before its pipe was seen: what one shell started at once, and reads from a pipe.
            found += [(read, 'started together') for read in self.children.get(tuple(ties['parent']), ())
                      if read.get('pipes') is None and abs(read['start'] - me[1]) <= TOGETHER]
        return next(((read, how) for read, how in found
                     if (read['pid'], read['start']) != me and joined(read, alive_at)), None)


_TIES = {
    'pipeline': 'It writes into a pipeline that ends in',
    'started by it': 'It started',
    'started it': 'It was started by',
    'started together': 'The same program started it at the same moment as the following one, which reads from a pipe:',
}


def describe_pair(read, how, connection):
    """(severity, text) for a program that read credentials and another, tied to it, that has this connection."""
    names = connection.get('names') or []
    where = f"{names[0]} ({connection['address']})" if names else connection['address']
    files = ', '.join(read['files'][:3]) + (f' and {len(read["files"]) - 3} more' if len(read['files']) > 3 else '')
    return 'HIGH', (
        f"{read['program']} (pid {read['pid']}) opened {files}, which it is not expected to read. {_TIES[how]} "
        f"{connection['program']} (pid {connection['pid']}), which within ten minutes had a connection to "
        f"{where}:{connection['port']}/{connection['protocol']}. What was sent is not known: a connection does not "
        'prove what was in it')


def describe(read, connection):
    """(severity, text) for a process that read credentials and has this connection."""
    service = upload_service(connection.get('names'))
    dropped = read['dropped'] or connection.get('deleted') or any(
        str(connection.get(key) or '').startswith(TEMPORARY + ('/memfd:',)) for key in ('executable', 'script'))
    names = connection.get('names') or []
    where = f"{names[0]} ({connection['address']})" if names else connection['address']
    files = ', '.join(read['files'][:3]) + (f' and {len(read["files"]) - 3} more' if len(read['files']) > 3 else '')
    why = (', a service password stealers send to' if service else '') + (
        ', and runs from a temporary folder, a deleted file or memory' if dropped else '')
    return 'CRITICAL' if service or dropped else 'HIGH', (
        f"{connection['program']} (pid {connection['pid']}) opened {files}, which it is not expected to read, and "
        f"within ten minutes had a connection to {where}:{connection['port']}/{connection['protocol']}{why}. What was "
        'sent is not known')
