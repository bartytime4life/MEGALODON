"""The host's own process tree, learned: which programs each program starts, and when a new pair is surprising.

``process_ancestry`` judges a fixed list (a web server starting a shell). This module learns the host's own exec
graph instead: an edge is (parent program, child program), counted once per process start seen. A child that a
parent has never started is not equally surprising for every parent. A login shell starts new programs every day; a
database or a cron daemon starts the same few for months. Good and Turing's missing-mass estimate says how often a
parent's next child has been new so far, from that parent's own history:

    missing mass = N1 / n

where n is how many child starts were counted for the parent and N1 how many of its children were seen exactly once
(I. J. Good, "The population frequencies of species and the estimation of population parameters", Biometrika 40,
1953, from Turing's wartime work). A new edge is reported only when its parent has a long history and a small missing
mass. That is a learned "this program's children are a closed set", without a list:

* ``EXEC_EDGE_NEW`` MEDIUM: the parent has started at least ``MIN_PARENT_STARTS`` children and its missing mass is
  at most ``CLOSED_MASS`` (1 in 100). With no singleton yet, the estimate is taken as 1 / n, never zero.
* ``EXEC_EDGE_NEW`` LOW: the same, with a missing mass up to ``SURPRISE_MASS`` (1 in 20).
* Above that, or with a shorter history, the new edge is learned and counted as expected novelty, not reported.

``check`` reads /proc, reports, then records what it saw (each new edge is reported once). A snapshot sees only the
processes alive at that moment. With ``--from-log`` it reads instead every start the tamper-evident command log
(``megalodon commands record``) wrote since the last run, which catches short-lived children too: a child's parent
program is the latest earlier log line for its parent's process id. Command lines are never stored or shown, only
program paths. Read-only towards the system.
"""
from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import stat
import tempfile

from .process_ancestry import read_proc

SCHEMA = 'megalodon-exec-graph-v1'
REPORT_SCHEMA = 'megalodon-exec-graph-report-v1'
DEFAULT_MODEL = '~/.config/megalodon/exec-graph.json'
MAX_MODEL_BYTES = 16 * 1024 * 1024
MAX_PROCESSES = 65536
MAX_PARENTS = 4096
MAX_CHILDREN = 1024
MIN_PARENT_STARTS = 30
CLOSED_MASS = 0.01
SURPRISE_MASS = 0.05
RULES = {
    'EXEC_EDGE_NEW': ('A program started a program it has never started here before, although what it starts had '
                      'settled into a closed set (Good-Turing missing mass). An exploited service, a planted '
                      'scheduled job or a tampered hook changes what a quiet program starts.'),
}


class GraphError(ValueError):
    pass


def _now():
    return datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def program(proc):
    """The program's path, or its kernel name when the path cannot be read (another user's process, without root)."""
    return proc.path or f'comm:{proc.comm}'


def snapshot(root='/'):
    """dict(starts={(pid, start): (parent program, child program, uid)}, gaps, processes)."""
    base = Path(root, 'proc')
    try:
        with os.scandir(base) as listing:
            pids = sorted(int(e.name) for e in listing if e.name.isdigit())
    except OSError as exc:
        raise GraphError(f'{base} cannot be read: {exc.strerror}') from None
    gaps = []
    if len(pids) > MAX_PROCESSES:
        gaps.append(f'only the first {MAX_PROCESSES} processes were read')
        pids = pids[:MAX_PROCESSES]
    procs = {pid: item for pid in pids if (item := read_proc(base, pid)) is not None}
    starts, unreadable = {}, 0
    for item in procs.values():
        parent = procs.get(item.ppid)
        if parent is None or (not item.path and not item.argv):     # init, and kernel threads
            continue
        if not item.path or not parent.path:
            unreadable += 1
        starts[(item.pid, item.start)] = (program(parent), program(item), item.uid)
    if unreadable:
        gaps.append(f'{unreadable} edges name a program by its 15-character kernel name, because its path could '
                    'not be read' + ('; run as root to see every path' if os.geteuid() else ''))
    return dict(starts=starts, gaps=gaps, processes=len(procs))


def log_starts(log, after, after_mac=None, key_id=None):
    """dict(starts, gaps, last, mac, key_id) from command log lines with a sequence number above `after`.

    `after_mac` and `key_id` are what the last run saw at `after`. When the log was started over (another key, a
    different line at that number, or no line that far), it is read again from its first line, with a gap. The log
    is not verified here (``megalodon commands verify`` does that)."""
    from . import command_log
    try:
        lines = command_log.entries(log)
    except (command_log.CommandLogError, OSError) as exc:
        raise GraphError(f'command log cannot be read: {exc}') from None
    programs, starts, gaps, orphans = {}, {}, [], 0
    if not lines:
        gaps.append(f'no command log at {log}; run megalodon commands init and record')
    numbered = [e for e in lines if type(e.get('seq')) is int]
    newest = numbered[-1] if numbered else {}
    at_mark = next((e for e in numbered if e['seq'] == after), None)
    if after and numbered and ((key_id is not None and newest.get('key_id') != key_id)
                               or (at_mark is not None and after_mac is not None and at_mark.get('mac') != after_mac)
                               or max(e['seq'] for e in numbered) < after):
        gaps.append('the command log was started over since the last run: it was read again from its first line')
        after = 0
    last, mac = after, after_mac
    for entry in lines:
        if entry.get('unreadable') or type(entry.get('pid')) is not int:
            continue
        seq, pid, path, start = entry['seq'], entry['pid'], entry.get('program') or '', entry.get('start')
        if seq > after:
            parent, parent_start = programs.get(entry.get('ppid'), (None, None))
            # A process id seen earlier but started after this child is a reused id, not this child's parent.
            if parent is None or (type(start) is int and type(parent_start) is int and parent_start > start):
                orphans += 1
            elif path:
                starts[(pid, f"seq{seq}")] = (parent, path, entry.get('uid'))
            if seq > last:
                last, mac = seq, entry.get('mac')
        if path:
            programs.pop(pid, None)
            programs[pid] = (path, start)
            if len(programs) > 4 * MAX_PROCESSES:
                programs.pop(next(iter(programs)))
    if orphans:
        gaps.append(f'{orphans} logged starts have a parent that started before the log, so they were not counted')
    return dict(starts=starts, gaps=gaps, last=last, mac=mac, key_id=newest.get('key_id', key_id))


def missing_mass(children):
    """(n, N1, Good-Turing estimate floored at 1 / n) for one parent's {child: count}."""
    n = sum(children.values())
    singletons = sum(1 for count in children.values() if count == 1)
    return n, singletons, (max(singletons, 1) / n if n else 1.0)


def grade(children):
    """The severity a new child of this parent gets, or None while new children are still expected."""
    n, _singletons, mass = missing_mass(children)
    if n < MIN_PARENT_STARTS or mass > SURPRISE_MASS:
        return None
    return 'MEDIUM' if mass <= CLOSED_MASS else 'LOW'


def _empty():
    return dict(schema=SCHEMA, created_at=_now(), updated_at=None, runs=0, parents={}, seen=[])


def load(path):
    path = Path(path).expanduser()
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        return _empty()
    except OSError as exc:
        raise GraphError(f'exec graph {path} cannot be opened: {exc.strerror}') from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise GraphError(f'exec graph {path} must be a mode-600 file owned by you')
        raw = os.read(fd, MAX_MODEL_BYTES + 1)
    finally:
        os.close(fd)
    if len(raw) > MAX_MODEL_BYTES:
        raise GraphError(f'exec graph {path} is larger than {MAX_MODEL_BYTES // (1024 * 1024)} MiB')
    try:
        value = json.loads(raw)
    except (ValueError, RecursionError):
        raise GraphError('exec graph is not valid JSON') from None
    if type(value) is not dict or value.get('schema') != SCHEMA or type(value.get('parents')) is not dict \
            or type(value.get('seen')) is not list or type(value.get('runs')) is not int or any(
                type(children) is not dict or any(type(c) is not int or c < 1 for c in children.values())
                for children in value['parents'].values()) \
            or value['runs'] < 0 or any(type(k) is not str for k in value['seen']) \
            or type(value.get('log_seq', 0)) is not int or value.get('log_seq', 0) < 0 \
            or value.get('source') not in (None, 'running processes', 'command log') \
            or any(type(value.get(k)) not in (str, type(None)) for k in ('log_mac', 'log_key_id')):
        raise GraphError('exec graph has an unsupported format')
    return value


def _write(path, value):
    path = Path(path).expanduser()
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    handle, temporary = tempfile.mkstemp(prefix='.exec-graph-', dir=path.parent)
    try:
        os.fchmod(handle, 0o600)
        with os.fdopen(handle, 'w', encoding='utf-8') as stream:
            json.dump(value, stream, sort_keys=True, separators=(',', ':'))
        os.replace(temporary, path)
    except BaseException:
        if os.path.exists(temporary):
            os.unlink(temporary)
        raise


def _key(pid_start):
    pid, start = pid_start
    return f'{pid}:{start}'


def check(model=DEFAULT_MODEL, *, root='/', record=True, now=None, log=None):
    """Report new edges whose parent's children had settled, then (unless record is False) learn this snapshot, or
    the command log lines written since the last run when `log` is given."""
    now = now or _now()
    state = load(model)
    source = 'command log' if log is not None else 'running processes'
    if state.get('source', source) != source:
        # A start counted from one source would be counted again from the other, inflating every parent's history.
        raise GraphError(f"exec graph {Path(model).expanduser()} learned from the {state['source']}; give "
                         f'--model another file to learn from the {source}')
    if log is not None:
        current = log_starts(log, state.get('log_seq', 0), state.get('log_mac'), state.get('log_key_id'))
        current['processes'] = None
        seen_before = set()
    else:
        current = snapshot(root)
        seen_before = set(state['seen'])
    gaps = list(current['gaps'])
    parents = state['parents']
    new_edges, expected, counted = {}, 0, 0
    fresh = {k: v for k, v in current['starts'].items() if _key(k) not in seen_before}
    for _start, (parent, child, uid) in sorted(fresh.items()):
        children = parents.get(parent, {})
        if child in children:
            continue
        edge = new_edges.get((parent, child))
        if edge is None:
            edge = new_edges[(parent, child)] = dict(instances=0, uids=set(), severity=grade(children),
                                                     history=missing_mass(children))
        edge['instances'] += 1
        if uid is not None:
            edge['uids'].add(uid)
    findings = []
    for (parent, child), edge in sorted(new_edges.items()):
        if edge['severity'] is None:
            expected += 1
            continue
        n, singletons, mass = edge['history']
        findings.append(dict(
            rule_id='EXEC_EDGE_NEW', severity=edge['severity'], attack=['T1059'], summary=RULES['EXEC_EDGE_NEW'],
            parent=parent, child=child, instances=edge['instances'], uids=sorted(edge['uids'], key=str)[:8],
            parent_starts=n, parent_children=len(parents.get(parent, {})), singletons=singletons,
            missing_mass=round(mass, 6),
            message=f'{parent} started {child}, which it had not started in {n} counted starts of '
                    f'{len(parents.get(parent, {}))} programs (missing mass {mass:.3f})'))
    findings.sort(key=lambda f: (('MEDIUM', 'LOW').index(f['severity']), f['parent'], f['child']))
    if record:
        for _start, (parent, child, _uid) in fresh.items():
            children = parents.get(parent)
            if children is None:
                if len(parents) >= MAX_PARENTS:
                    gaps.append(f'more than {MAX_PARENTS} parent programs: new ones were not learned')
                    continue
                children = parents[parent] = {}
            if child not in children and len(children) >= MAX_CHILDREN:
                gaps.append(f'{parent} has more than {MAX_CHILDREN} child programs: new ones were not learned')
                continue
            children[child] = children.get(child, 0) + 1
            counted += 1
        state['source'] = source
        if log is not None:
            state.update(runs=state['runs'] + 1, updated_at=now, log_seq=current['last'], log_mac=current['mac'],
                         log_key_id=current['key_id'])
        else:
            state.update(runs=state['runs'] + 1, updated_at=now, seen=sorted(_key(k) for k in current['starts']))
        _write(model, state)
    return dict(schema=REPORT_SCHEMA, action='check', checked_at=now, model=str(Path(model).expanduser()),
                source=source,
                runs=state['runs'], recorded=record, processes=current['processes'], new_starts=len(fresh),
                starts_counted=counted, new_edges=len(new_edges), expected_novelty=expected, findings=findings,
                gaps=list(dict.fromkeys(gaps)),
                note=f'A new edge is reported only when its parent has at least {MIN_PARENT_STARTS} counted starts '
                     f'and a Good-Turing missing mass of at most {SURPRISE_MASS}. Each new edge is reported once and '
                     'then learned. A snapshot sees only processes alive when it runs. Command lines are not read '
                     'into the model or shown.')


def show(model=DEFAULT_MODEL):
    """Each learned parent with its counted starts, distinct children, singletons and missing mass."""
    state = load(model)
    rows = []
    for parent, children in state['parents'].items():
        n, singletons, mass = missing_mass(children)
        rows.append(dict(parent=parent, starts=n, children=len(children), singletons=singletons,
                         missing_mass=round(mass, 6), settled=grade(children) is not None))
    rows.sort(key=lambda r: (not r['settled'], r['missing_mass'], r['parent']))
    return dict(schema=REPORT_SCHEMA, action='show', model=str(Path(model).expanduser()), runs=state['runs'],
                updated_at=state.get('updated_at'), parents=rows)
