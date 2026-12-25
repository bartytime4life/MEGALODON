"""Proof of fix: what became of each fix `megalodon vulns check` found waiting.

A finding that disappears says only that the last look did not see it. This module follows each fix from the check
that first saw it waiting, keeps what was seen before and after, and ends it one of three ways:

* **fixed**: dpkg lists a version at or above the fix, every process that could still run the old code was looked
  at and none does, and a fix that needs a restart of the machine has had one;
* **still present**: the old version is still installed, or the new one is installed while a program or the kernel
  still runs the old code;
* **cannot tell**: something needed to say either could not be read. Seeing nothing is never proof.

"fixed" is about the package's own fix on this machine. It does not say that the flaw was never used, or that a copy
outside the package manager (a container, a snap, /opt) has the fix.

The history is one private file beside the checks' results. Nothing is installed, restarted, fetched or sent, and no
outcome decides anything.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import re
import stat
import tempfile

from .ubuntu_notices import MAX_STATUS, VERSION, _in_use, version_key

SCHEMA = 'megalodon-fix-proof-v1'
DEFAULT_PATH = '~/.local/state/megalodon/fix-proof.json'
MAX_BYTES = 4 * 1024 * 1024
MAX_FIXES = 500             # fixes followed at once, ended ones included
KEEP_DAYS = 90              # an ended fix, or one that cannot be told, stays listed this long
MAX_FILES = 128             # code files remembered for one fix
MAX_TARGETS = 64            # packages of one fix
NAMED = 4                   # programs or packages named in one sentence
LISTED = 8                  # programs or CVEs kept for one fix
OUTCOMES = ('still_present', 'cannot_tell', 'fixed')
STAGES = ('not_restarted', 'not_booted', 'not_installed')
WORDS = dict(still_present='still present', cannot_tell='cannot tell', fixed='fixed')
_STAMP = '%Y-%m-%dT%H:%M:%SZ'
# Script code is read into the interpreter and leaves no trace in what a process maps, so for a package that ships
# scripts an interpreter older than the update may still hold the old ones.
_SCRIPTS = {'.py': 'python', '.pm': 'perl', '.pl': 'perl', '.rb': 'ruby', '.php': 'php', '.js': 'node',
            '.jar': 'java'}
_INTERPRETER = re.compile(r'^(python|perl|ruby|php|node|java)')
_PF_KTHREAD = 0x00200000


# ------------------------------------------------------------------ the kept history

def _time(value):
    try:
        return type(value) is str and bool(datetime.strptime(value, _STAMP))
    except ValueError:
        return False


def _texts(value, limit):
    return type(value) is list and len(value) <= limit and all(type(v) is str for v in value)


def _version(value):
    try:
        return value is None or (type(value) is str and bool(VERSION.fullmatch(value) and version_key(value)))
    except ValueError:
        return False


def _target(value):
    return (type(value) is dict and set(value) == {'package', 'arch', 'by', 'was', 'fixed'}
            and type(value['package']) is str and type(value['arch']) is str and value['by'] in ('package', 'source')
            and (value['was'] is None or type(value['was']) is str) and type(value['fixed']) is str)


def _entry(value):
    return (type(value) is dict
            and set(value) == {'key', 'manager', 'targets', 'security', 'kernel', 'reboot_asked', 'cves',
                               'cves_total', 'notices', 'files', 'first_seen', 'changed_at', 'outcome', 'stage',
                               'reason', 'closed', 'offered', 'before', 'after'}
            and all(type(value[k]) is str for k in ('key', 'manager', 'reason'))
            and type(value['targets']) is list and len(value['targets']) <= MAX_TARGETS
            and all(_target(t) and (value['manager'] != 'apt' or (_version(t['was']) and _version(t['fixed'])))
                    for t in value['targets'])
            and all(type(value[k]) is bool for k in ('security', 'kernel', 'closed', 'offered'))
            and (value['reboot_asked'] is None or _time(value['reboot_asked']))
            and _texts(value['cves'], LISTED) and type(value['cves_total']) is int
            and _texts(value['notices'], LISTED) and _texts(value['files'], MAX_FILES)
            and _time(value['first_seen']) and _time(value['changed_at'])
            and value['outcome'] in OUTCOMES and (value['stage'] is None or value['stage'] in STAGES)
            and type(value['before']) is dict and type(value['after']) is dict)


def load(path=None):
    """The kept fixes, [] when none were. ValueError or OSError when the file cannot be trusted."""
    try:
        fd = os.open(Path(path or DEFAULT_PATH).expanduser(),
                     os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0))
    except FileNotFoundError:
        return []
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or (os.name == 'posix' and (info.st_uid != os.geteuid()
                                                                      or info.st_mode & 0o077)):
            raise ValueError('the record of fixes must be a mode-600 file owned by you')
        data = stream.read(MAX_BYTES + 1)
    try:
        value = json.loads(data) if len(data) <= MAX_BYTES else None
    except (ValueError, RecursionError):
        value = None
    kept = value.get('fixes') if type(value) is dict and value.get('schema') == SCHEMA else None
    if type(kept) is not list or len(kept) > MAX_FIXES or not all(_entry(entry) for entry in kept):
        raise ValueError('the record of fixes is not in a form this version reads')
    return kept


def save(fixes, path=None):
    path = Path(path or DEFAULT_PATH).expanduser()
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    handle, temporary = tempfile.mkstemp(prefix='.fix-proof-', dir=path.parent)       # mode 600
    try:
        with os.fdopen(handle, 'w', encoding='utf-8') as stream:
            json.dump(dict(schema=SCHEMA, fixes=fixes), stream, sort_keys=True)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    except BaseException:
        if os.path.exists(temporary):
            os.unlink(temporary)
        raise


# ------------------------------------------------------------------ what this machine shows now

def dpkg(root='/'):
    """[(package, arch, source, source version, version, state)] or None when dpkg's list cannot be read."""
    try:
        with open(Path(root, 'var/lib/dpkg/status'), 'rb') as stream:
            raw = stream.read(MAX_STATUS + 1)
    except OSError:
        return None
    if len(raw) > MAX_STATUS:
        return None
    rows = []
    for stanza in raw.decode('utf-8', 'replace').split('\n\n'):
        fields = {}
        for line in stanza.splitlines():
            key, sep, value = line.partition(': ')
            if sep and key in ('Package', 'Status', 'Architecture', 'Source', 'Version'):
                fields.setdefault(key, value.strip())
        state = fields.get('Status', '').split()
        if len(state) != 3 or state[2] in ('config-files', 'not-installed') or not fields.get('Package') \
                or not fields.get('Version'):
            continue
        source, _, version = fields.get('Source', fields['Package']).partition(' ')
        rows.append((fields['Package'], fields.get('Architecture', ''), source,
                     version.strip('() ') or fields['Version'], fields['Version'], state[2]))
    return rows


def _boot_time(root):
    try:
        for line in Path(root, 'proc/stat').read_text('ascii', 'replace').splitlines():
            if line.startswith('btime '):
                return int(line.split()[1])
    except (OSError, ValueError, IndexError):
        pass
    return None


def _started(root, pid, boot):
    """(when a process started or None when that is unknown, whether it can run a package's code at all, its short
    name), or None when it is gone."""
    try:
        text = Path(root, 'proc', str(pid), 'stat').read_text('utf-8', 'replace')
    except OSError:
        return None
    fields, name = text.rpartition(')')[2].split(), text.partition('(')[2].rpartition(')')[0]
    try:
        kernel_thread = bool(int(fields[6]) & _PF_KTHREAD)
    except (ValueError, IndexError):
        kernel_thread = False
    if kernel_thread or (fields and fields[0] in ('Z', 'X')):
        return None, False, name
    try:
        return (boot + int(fields[19]) / os.sysconf('SC_CLK_TCK') if boot is not None else None), True, name
    except (ValueError, IndexError, OSError):
        return None, True, name


class Facts:
    """One check's reading of the machine, for judging every fix by the same evidence."""

    def __init__(self, root, manager, owner, procs, exposed, kernel, now, lists_read=True):
        from .vuln_check import _usr_merged, _version_key
        self.root, self.manager, self.owner, self.procs, self.exposed = root, manager, owner, procs, exposed
        self.running, self.newest, self.asked, self.asking = kernel
        self.behind_kernel = bool(self.newest and _version_key(self.newest) > _version_key(self.running))
        self.now, self.lists_read = now, lists_read
        self.at = now.strftime(_STAMP)
        self.rows = dpkg(root) if manager == 'apt' else None
        self.in_use = None if self.rows is None else _in_use(self.rows, self.running)
        self.boot = _boot_time(root)
        try:
            pids = {int(name) for name in os.listdir(Path(root, 'proc')) if name.isdigit()}
        except OSError:
            pids = set()
        # With hidepid, other accounts' processes are not even listed. Process 1 always runs: not seeing it means
        # that what is listed is not everything.
        self.all_listed = os.geteuid() == 0 or 1 in pids
        self.unread = []
        for pid in sorted(pids - set(procs)):
            seen = _started(root, pid, self.boot)
            if seen is not None and seen[1]:
                self.unread.append((seen[0], f'{seen[2]} (pid {pid})'))
        self.old_code, self.unowned, self.runs = [], [], {}
        for pid, info in sorted(procs.items()):
            for path in info['files'] | info['stale'] | {info['program']}:
                package = owner.get(path) or owner.get(_usr_merged(path))
                if path in info['stale']:
                    self.old_code.append((pid, info['program'], path, package))
                    if package is None:
                        self.unowned.append((pid, info['program'], path))
                elif package is not None:
                    self.runs.setdefault(package.partition(':')[0], []).append((pid, info['program'], path, package))
        self._scripts = None
        self._installed_at = {}

    def scripts(self, names):
        """The interpreters whose scripts these packages ship."""
        if self._scripts is None:
            self._scripts = {}
            for path, package in self.owner.items():
                language = _SCRIPTS.get(os.path.splitext(path)[1])
                if language and not path.startswith('/usr/share/doc/'):
                    self._scripts.setdefault(package.partition(':')[0], set()).add(language)
        return set().union(*(self._scripts.get(name, set()) for name in names)) if names else set()

    def installed_at(self, rows):
        """When dpkg last unpacked these packages: it writes a package's file list then. None when unknown."""
        times = []
        for package, arch, *_ in rows:
            if (package, arch) not in self._installed_at:
                found = None
                for name in (f'{package}:{arch}.list', f'{package}.list'):
                    try:
                        found = Path(self.root, 'var/lib/dpkg/info', name).stat().st_mtime
                        break
                    except OSError:
                        continue
                self._installed_at[package, arch] = found
            times.append(self._installed_at[package, arch])
        return None if not times or None in times else max(times)


def _names(values, limit=NAMED):
    values = list(dict.fromkeys(values))
    return ', '.join(values[:limit]) + (f' and {len(values) - limit} more' if len(values) > limit else '')


def _matches(target, row):
    if target['by'] == 'source':
        return row[2] == target['package']
    return row[0] == target['package'] and (not target['arch'] or row[1] in (target['arch'], 'all'))


def _rows(entry, facts):
    """[(target, the packages installed now that it is about)]."""
    # Kernels are installed side by side under new names, so a source is judged by those in use.
    return [(target, [row for row in (facts.in_use if target['by'] == 'source' else facts.rows)
                      if _matches(target, row)]) for target in entry['targets']]


def _owned(entry, rows, package):
    name, _, arch = (package or '').partition(':')
    return any(row[0] == name and (not arch or row[1] in (arch, 'all')) for row in rows) or \
        any(t['by'] == 'package' and t['package'] == name and (not arch or t['arch'] in ('', arch, 'all'))
            for t in entry['targets'])


def judge(entry, facts):
    """(outcome, stage, reason, whether that is final, what was seen now)."""
    seen = dict(at=facts.at, versions=[], kernel=facts.running, programs=[], old_code=[])

    def end(outcome, reason, stage=None, closed=False):
        return outcome, stage, reason, closed, seen

    if facts.manager != entry['manager']:
        return end('cannot_tell', f"{entry['manager']}'s packages could not be read")
    if entry['manager'] != 'apt':
        if not facts.lists_read:
            return end('cannot_tell', f"{entry['manager']}'s update notices could not be read")
        return end('cannot_tell', f"{entry['manager']} no longer offers this fix, but installed versions are not "
                                  'compared here, so whether it was installed is not known', closed=True)
    if facts.rows is None:
        return end('cannot_tell', "dpkg's list of installed packages could not be read")
    matched = _rows(entry, facts)
    rows = list(dict.fromkeys(row for _target, found in matched for row in found))
    seen['versions'] = [f'{row[0]} {row[4]}' for row in rows[:LISTED]]
    using = [(pid, program) for name in dict.fromkeys(row[0] for row in rows)
             for pid, program, _path, package in facts.runs.get(name, ()) if _owned(entry, rows, package)]
    seen['programs'] = sorted({program for _pid, program in using})[:LISTED]
    if entry['targets'] and not rows:
        return end('cannot_tell', 'the package is no longer installed, so there is no fixed version to compare',
                   closed=True)
    older, unread = [], []
    for target, found in matched:
        for row in found:
            version = row[3] if target['by'] == 'source' else row[4]
            try:
                if version_key(version) < version_key(target['fixed']):
                    older.append(f"{row[0]} {version} is installed and {target['fixed']} has the fix")
            except ValueError:
                unread.append(row[0])
    if older:
        return end('still_present', f'the fix is not installed: {_names(older, 2)}', 'not_installed')
    if unread:
        return end('cannot_tell', f'the installed version of {_names(unread)} could not be read')
    unfinished = [row[0] for row in rows if row[5] not in ('installed', 'triggers-awaited', 'triggers-pending')]
    if unfinished:
        return end('still_present', f'the installation of {_names(unfinished)} did not finish', 'not_installed')
    # On disk. Is it in effect?
    old = [(pid, program) for pid, program, path, package in facts.old_code
           if _owned(entry, rows, package) or path in entry['files']]
    if old:
        seen['old_code'] = [dict(pid=pid, program=program) for pid, program in list(dict.fromkeys(old))[:LISTED]]
        return end('still_present', 'the fix is installed, but '
                   + _names([f'{program} (pid {pid})' for pid, program in old])
                   + ' still runs the old code: restart it', 'not_restarted')
    if entry['kernel'] and facts.behind_kernel:
        return end('still_present', f'the fix is installed, but the machine still runs kernel {facts.running} and '
                                    f'{facts.newest} is installed: restart the machine', 'not_booted')
    asked = facts.asked and (not entry['targets'] or not facts.asking
                             or any(row[0] in facts.asking for row in rows))
    if asked:
        return end('still_present', 'the fix is installed, but the system asked for a restart of the machine and '
                                    'has not had one', 'not_booted')
    if entry['kernel'] and not facts.newest:
        return end('cannot_tell', 'no kernel is in /boot to compare the running one with')
    if entry['reboot_asked'] is not None:
        since = datetime.strptime(entry['reboot_asked'], _STAMP).replace(tzinfo=timezone.utc).timestamp()
        if facts.boot is None or facts.boot <= since:
            return end('cannot_tell', 'the system had asked for a restart of the machine, and none is seen since')
    if not facts.procs or not facts.all_listed:
        return end('cannot_tell', 'the running programs could not be listed, so old code may still run')
    if facts.unowned:
        # A file an update renamed belongs to no package afterwards: it may be this one's.
        return end('cannot_tell', 'the fix is installed, but '
                   + _names([f'{program} (pid {pid})' for pid, program, _path in facts.unowned])
                   + ' runs replaced code that no installed package lists, which may be the old one: restart it')
    installed = facts.installed_at(rows)

    def before(start):
        return installed is None or start is None or start <= installed

    if rows:
        hidden = [name for start, name in facts.unread if before(start)]
        if hidden:
            return end('cannot_tell', f'the fix is installed, but {_names(hidden)} has run since before it and could '
                                      'not be read: ' + ('run the check as root, or restart the machine'
                                                         if os.geteuid() else 'restart it, or the machine'))
        languages = facts.scripts({row[0] for row in rows})
        holding = []
        for pid, info in sorted(facts.procs.items()) if languages else ():
            match = _INTERPRETER.match(os.path.basename(info['program']))
            if match and match[1] in languages:
                started = _started(facts.root, pid, facts.boot)
                if started is not None and before(started[0]):
                    holding.append(f"{info['program']} (pid {pid})")
        if holding:
            return end('cannot_tell', f'the fix is installed, but it includes scripts, and {_names(holding)} has run '
                                      'since before it and may hold the old ones: restart it')
    if not entry['targets']:
        return end('fixed', f'the machine was restarted and runs kernel {facts.running}' if not entry['kernel'] else
                   f'the machine runs kernel {facts.running}, the newest installed', closed=True)
    return end('fixed', f'{_names(seen["versions"])} installed'
               + (f', the machine runs kernel {facts.running}' if entry['kernel'] else '')
               + (f'; the new code is running in {_names(seen["programs"])}' if seen['programs'] else
                  ', and no running program uses the old code'), closed=True)


# ------------------------------------------------------------------ following each fix

def _wanted(facts, security, cves):
    """{key: what a waiting fix is about}: by source package on apt systems, so that apt's list and Ubuntu's notices
    speak of one fix once."""
    found = {}

    def add(key, target, more=None):
        item = found.setdefault(key, dict(targets=[], cves=[], cves_total=0, notices=[]))
        item['targets'].append(target)
        if more:
            item.update(more)

    if facts.manager == 'apt':
        sources = {(row[0], row[1]): row[2] for row in facts.rows or ()}
        for update in security.values():
            # A package that is not installed yet comes in with another's fix; it has no old version of its own.
            if not update.get('installed') or facts.rows is None:
                continue
            arch = update.get('arch') or ''
            source = sources.get((update['name'], arch)) or sources.get((update['name'], 'all')) or update['name']
            add(source, dict(package=update['name'], arch=arch, by='package', was=update['installed'],
                             fixed=update['available']))
        for behind in cves.get('behind', ()) if facts.rows is not None else ():
            add(behind['source'],
                dict(package=behind['source'], arch='', by='source', was=behind['installed'], fixed=behind['fixed']),
                dict(cves=[row['cve'] for row in behind['cves'][:LISTED]], cves_total=len(behind['cves']),
                     notices=behind['notices'][:LISTED]))
    else:
        for name, update in security.items():
            add(name, dict(package=name, arch='', by='package', was=None, fixed=update['available']),
                dict(notices=[update['advisory']]))
    for item in found.values():
        item['targets'] = [t for t in item['targets'] if facts.manager != 'apt'
                           or (_version(t['was']) and _version(t['fixed']))][:MAX_TARGETS]
    return {key: item for key, item in found.items() if item['targets']}


def _is_kernel(targets):
    return any(re.match(r'linux-(image|generic|modules)|linux$|linux-(signed|meta)', t['package']) for t in targets)


def _new(key, facts, targets, *, security, kernel, cves=(), cves_total=0, notices=()):
    entry = dict(key=key, manager=facts.manager or 'none', targets=targets, security=security, kernel=kernel,
                 reboot_asked=None, cves=list(cves), cves_total=cves_total, notices=list(notices), files=[],
                 first_seen=facts.at, changed_at=facts.at, outcome='still_present', stage='not_installed', reason='',
                 closed=False, offered=False, before={}, after={})
    return entry


def _raise(entry, item):
    """A newer fix for one still open: the versions first seen stay, the version to reach goes up."""
    known = {(t['package'], t['arch'], t['by']): t for t in entry['targets']}
    for target in item['targets']:
        old = known.get((target['package'], target['arch'], target['by']))
        if old is None:
            if len(entry['targets']) < MAX_TARGETS:
                entry['targets'].append(target)
        elif entry['manager'] != 'apt':
            old['fixed'] = target['fixed']
        elif version_key(target['fixed']) > version_key(old['fixed']):
            old['fixed'] = target['fixed']
    entry['security'] = True
    if item['cves_total']:
        entry.update(cves=item['cves'], cves_total=item['cves_total'])
    entry['notices'] = list(dict.fromkeys(item['notices'] + entry['notices']))[:LISTED]


def _remember(entry, facts):
    """Keep which code files of the fix's packages are running: an update can rename one, and then no package lists
    the old name that a program may still run."""
    names = {t['package'] for t in entry['targets'] if t['by'] == 'package'}
    if facts.rows is not None:
        names |= {row[0] for _target, found in _rows(entry, facts) for row in found}
    files = dict.fromkeys(entry['files'])
    for name in sorted(names):
        files.update(dict.fromkeys(path for _pid, _program, path, _package in facts.runs.get(name, ())))
    entry['files'] = list(files)[:MAX_FILES]


def _settle(entry, facts, waiting=False):
    if waiting and facts.manager != 'apt':
        result = ('still_present', 'not_installed', f'{facts.manager} still offers the fix: '
                  + _names([t['fixed'] for t in entry['targets']]), False,
                  dict(at=facts.at, versions=[], kernel=facts.running, programs=[], old_code=[]))
    else:
        result = judge(entry, facts)
    outcome, stage, reason, closed, seen = result
    if (outcome, stage) != (entry['outcome'], entry['stage']) or not entry['reason']:
        entry['changed_at'] = facts.at
    entry.update(outcome=outcome, stage=stage, reason=reason, closed=closed, offered=waiting, after=seen)
    if stage == 'not_booted' and facts.asked and entry['reboot_asked'] is None:
        entry['reboot_asked'] = facts.at


def follow(kept, facts, security, cves):
    """(every fix followed, how many could not be): the kept ones judged again, and those waiting now."""
    wanted = _wanted(facts, security, cves)
    fixes, limit = [], (facts.now - timedelta(days=KEEP_DAYS)).strftime(_STAMP)
    active = {}
    for entry in kept:
        if not entry['closed']:
            _settle(entry, facts, waiting=entry['key'] in wanted)
            if not entry['closed']:
                active[entry['key']] = entry
        if entry['outcome'] == 'still_present' or entry['changed_at'] >= limit:
            fixes.append(entry)
        else:
            active.pop(entry['key'], None)
    opened = []

    def start(entry):
        opened.append(entry)
        active[entry['key']] = entry

    for key, item in wanted.items():
        if key in active:
            _raise(active[key], item)
        else:
            start(_new(key, facts, item['targets'], security=True, kernel=_is_kernel(item['targets']),
                       cves=item['cves'], cves_total=item['cves_total'], notices=item['notices']))
        _settle(active[key], facts, waiting=True)
    # Installed before any check saw it waiting, as unattended upgrades do, and not in effect yet.
    for _pid, _program, _path, package in facts.old_code if facts.rows is not None else ():
        if package is None:
            continue
        name, _, arch = package.partition(':')
        rows = [row for row in facts.rows if row[0] == name and (not arch or row[1] in (arch, 'all'))]
        if not rows or not _version(rows[0][4]) or \
                any(_owned(entry, [], package) or entry['key'] == rows[0][2] for entry in active.values()):
            continue
        start(_new(rows[0][2], facts, [dict(package=name, arch=rows[0][1], by='package', was=None,
                                            fixed=rows[0][4])], security=False, kernel=False))
        _settle(active[rows[0][2]], facts)
    waits = any(e['stage'] == 'not_booted' for e in active.values())
    if facts.manager == 'apt' and facts.rows is not None and not waits and (facts.behind_kernel or facts.asked):
        start(_new('kernel', facts, [], security=False, kernel=facts.behind_kernel))
        _settle(active['kernel'], facts)
    for entry in active.values():
        _remember(entry, facts)
    for entry in opened:
        after = entry['after']
        entry['before'] = dict(after, exposed=any(
            pid in facts.exposed for name in {t['package'] for t in entry['targets']} | {
                v.partition(' ')[0] for v in after['versions']} for pid, *_ in facts.runs.get(name, ()))
            or any(p['pid'] in facts.exposed for p in after['old_code']))
    fixes = sorted(fixes + opened, key=_order)
    return fixes[:MAX_FIXES], max(0, len(fixes) - MAX_FIXES)


def _order(entry):
    """What still needs something first, installed but not in effect before not installed; then the latest."""
    return (OUTCOMES.index(entry['outcome']), STAGES.index(entry['stage']) if entry['stage'] else 0,
            not entry['security'], not entry['before'].get('exposed', False) if entry['before'] else True,
            [-ord(c) for c in entry['changed_at']], entry['key'])


def view(fixes, untracked=0, problem=None):
    """What the check prints and the report shows: every fix, without the files remembered for the next check."""
    return dict(counts={outcome: sum(1 for e in fixes if e['outcome'] == outcome) for outcome in OUTCOMES},
                untracked=untracked, problem=problem, kept_days=KEEP_DAYS,
                items=[{k: v for k, v in entry.items() if k not in ('files', 'manager', 'reboot_asked')}
                       for entry in fixes])


# ------------------------------------------------------------------ for the report

def _said(before, targets, key):
    if key == 'kernel':
        return f"kernel {before.get('kernel') or 'unknown'}"
    was = [f"{t['package']} {t['was']}" for t in targets if isinstance(t, dict) and t.get('was')]
    return _names(was) if was else 'an update already installed, old code still running'


def lines(value):
    """[{outcome, name, waiting, reason, cves, before, after}] from a kept result's `fixes`, or None when it has none this version
    can read: a kept result can have been written by an older version, or changed by hand."""
    if not isinstance(value, dict) or not isinstance(value.get('items'), list):
        return None
    out = []
    for item in value['items']:
        try:
            if item['outcome'] not in OUTCOMES or type(item['key']) is not str or type(item['reason']) is not str:
                continue
            cves = [c for c in item['cves'] if type(c) is str]
            more = item['cves_total'] - len(cves)
            before, after = item['before'], item['after']
            seen = _names([v for v in after.get('versions', []) if type(v) is str])
            out.append(dict(
                outcome=item['outcome'], name=item['key'], closed=item['closed'] is True,
                waiting=item['outcome'] == 'still_present' and item['stage'] == 'not_installed'
                and item['offered'] is True, reason=item['reason'],
                cves=', '.join(cves) + (f' and {more} more' if more > 0 else ''),
                before=f"{_said(before, item['targets'], item['key'])} ({before.get('at')})",
                after=(f"kernel {after.get('kernel')}" if item['key'] == 'kernel' else seen or 'no version read')
                + f" ({after.get('at')})"))
        except (KeyError, TypeError, AttributeError):
            continue
    return out
