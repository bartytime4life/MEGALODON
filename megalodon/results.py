"""The latest result of each check, kept for `megalodon report`.

Each `megalodon CHECK check` writes what it found, and when, to
``~/.local/state/megalodon/results/CHECK.json`` (mode 600, in a mode-700
folder): its findings, gaps and exit code. The scheduled checks so keep the
report current without it running any check again. A check that could not
run is kept too, with its exit code and the reason it gave, so the report can
tell "clean" from "broken" and from "never run". A check that stops with an
error is kept as well, so an older result is never shown as current.

Only the latest run of each check is kept. Results are what the check printed;
nothing here decides or changes anything.
"""
from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
try:
    import fcntl
except ImportError:  # Windows: only the Linux-only watches take the lock
    fcntl = None
import errno
import hashlib
import json
import os
from pathlib import Path
import stat
import tempfile

SCHEMA = 'megalodon-check-result-v1'
DEFAULT_FOLDER = '~/.local/state/megalodon/results'
MAX_BYTES = 4 * 1024 * 1024          # a result larger than this keeps its first findings only
MAX_FINDINGS = 500
MAX_CARRIED = 200                     # earlier findings kept open across incomplete runs; the rest are counted
NAMES = ('persistence', 'listeners', 'logwatch', 'devices', 'webroot', 'binaries', 'ebpf', 'containers',
         'hardening', 'packages', 'secrets', 'vulns', 'doors', 'boot', 'rootkit', 'logins', 'egress', 'credentials',
         'ancestry', 'tamper', 'clock', 'tpm', 'rhythm', 'web-crashes', 'trust', 'assets', 'recovery', 'malware',
         'assistants', 'extensions', 'access', 'keys')
# Checks that judge the owner's own file whole on every run: a finding gone from a run that ended is settled there,
# whatever that run could not read elsewhere. The run's gaps say what stays unknown.
# The malware check looks at each earlier match itself: one stays listed while its file is there and was not read again.
JUDGED_WHOLE = ('assets', 'malware')


class ResultError(OSError):
    pass


def _now():
    return datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def _folder(folder=None):
    return Path(folder or DEFAULT_FOLDER).expanduser()


def _findings(result):
    found = result.get('findings') if isinstance(result, dict) else None
    return found if isinstance(found, list) else []


def keep(check, result, exit_code, *, folder=None, now=None, reason=None):
    """Record `check`'s latest result. `result` is what the check printed, or None when it could not run;
    `reason` is what it said when it could not."""
    if check not in NAMES:
        raise ResultError(f'{check} is not a check whose results are kept')
    findings = _findings(result)
    # Counted before a very large result is cut, so the report's totals stay exact.
    severities = {}
    for finding in findings:
        level = str(finding.get('severity') or '').upper() if isinstance(finding, dict) else ''
        severities[level] = severities.get(level, 0) + 1
    record = dict(schema=SCHEMA, check=check, at=now or _now(), exit_code=exit_code,
                  ran=result is not None, findings=len(findings), severities=severities, result=result)
    if reason:
        record['reason'] = str(reason)[:500]
    target = _folder(folder)
    if check in JUDGED_WHOLE and result is not None and exit_code in (0, 1):
        carried = cleared = None
    else:
        carried, cleared = _carry(_previous(target / f'{check}.json'), result, exit_code, findings)
    if carried:
        record['carried'] = carried
    if cleared:
        record['cleared'] = cleared
    data = json.dumps(record, sort_keys=True, default=str)
    if len(data) > MAX_BYTES and isinstance(result, dict):
        # A very large report keeps its first findings and says so; the count stays exact.
        trimmed = {key: value for key, value in result.items() if key != 'findings'}
        trimmed['findings'] = findings[:MAX_FINDINGS]
        record.update(result=trimmed, truncated=True)
        data = json.dumps(record, sort_keys=True, default=str)
        if len(data) > MAX_BYTES:
            record.update(result=dict(findings=findings[:50]))
            data = json.dumps(record, sort_keys=True, default=str)
        if len(data) > MAX_BYTES and carried:
            # The earlier findings stay counted, by severity, when there is no room to list them.
            levels = dict(carried.get('severities') or {})
            for entry in carried['findings']:
                levels[_level(entry['finding'])] = levels.get(_level(entry['finding']), 0) + 1
            record['carried'] = dict(findings=[], total=carried['total'], severities=dict(sorted(levels.items())))
            data = json.dumps(record, sort_keys=True, default=str)
    target.mkdir(mode=0o700, parents=True, exist_ok=True)
    if check in SEEN_CHECKS:
        # Moving what an earlier version kept and replacing the result are one step: two checks at once, or one
        # run again after a failed write, move it once.
        with _locked(check, folder):
            _move_watch_record(check, folder)
            path = _write(check, data, target)
    else:
        path = _write(check, data, target)
    from . import since_looked
    try:
        since_looked.follow(check, record, folder=folder)
    except OSError:
        pass            # the result is kept all the same; the report says that not every run was followed
    return path


def complete(result, exit_code):
    """Whether a run read everything it looks at: it ran, ended as a check does (0 or 1) and named no gap."""
    if not isinstance(result, dict) or exit_code not in (0, 1):
        return False
    gaps = result.get('gaps')
    return not (isinstance(gaps, list) and gaps) and not result.get('truncated')


def _previous(path):
    """The record this run replaces, or None when there is none or it cannot be trusted."""
    try:
        return _read(path)
    except (ResultError, OSError):
        return None


def _current(result):
    """What a result has open: its findings, and the entries a persistence baseline holds that carry an intruder's
    signs (`suspicious`), which the report shows as findings too, marked as such."""
    result = result if isinstance(result, dict) else {}
    found = [f for f in _findings(result) if isinstance(f, dict)]
    suspicious = result.get('suspicious') if isinstance(result.get('suspicious'), list) else []
    return found + [dict(f, change='suspicious') for f in suspicious if isinstance(f, dict)]


def _level(finding):
    return str(finding.get('severity') or '').upper() if isinstance(finding, dict) else ''


def _open(record):
    """([(finding, last_seen)], {severity: count}) the record still had open: what it found and what it carried
    from before, then the severities of those it counted but did not list (a cut result, a capped carry)."""
    if not isinstance(record, dict):
        return [], {}
    listed = _findings(record.get('result'))
    found = [(f, record.get('at')) for f in _current(record.get('result'))]
    unlisted = {}
    saved = record.get('severities')
    if record.get('truncated') and isinstance(saved, dict):
        # A cut result counted every finding: those past the kept ones stay counted by severity.
        shown = {}
        for finding in listed:
            shown[_level(finding)] = shown.get(_level(finding), 0) + 1
        for level, count in saved.items():
            if isinstance(level, str) and type(count) is int and count > shown.get(level, 0):
                unlisted[level] = count - shown.get(level, 0)
    carried = record.get('carried') if isinstance(record.get('carried'), dict) else {}
    for entry in carried.get('findings') or []:
        if isinstance(entry, dict) and isinstance(entry.get('finding'), dict):
            found.append((entry['finding'], entry.get('last_seen')))
    before = carried.get('severities') if isinstance(carried.get('severities'), dict) else {}
    for level, count in before.items():
        if isinstance(level, str) and type(count) is int and count > 0:
            unlisted[level] = unlisted.get(level, 0) + count
    return found, unlisted


def _carry(previous, result, exit_code, findings):
    """(carried, cleared). A finding the last run had and this one does not is gone only when this run read
    everything: after an incomplete run (a gap, a cut result, a run that could not finish) it stays open, with
    when it was last seen. After a complete run, how many went is counted, and none are carried. Those counted but
    not listed are kept as counts by severity, so a serious one past the cap still counts."""
    now = {identity(f): _level(f) for f in findings if isinstance(f, dict)}
    now.update((identity(f), _level(f)) for f in _current(result))
    opened, unlisted = _open(previous)
    missing, known = [], set()
    for finding, last_seen in opened:
        key = identity(finding)
        if key in now or key in known:
            continue
        known.add(key)
        missing.append(dict(finding=finding, last_seen=last_seen))
    if complete(result, exit_code):
        # A count past either cap has no identity. Each distinct current finding
        # not already matched can account for one of those at its severity.
        # Credit only the minimum number that must have disappeared.
        if unlisted:
            for key in now.keys() - {identity(f) for f, _ in opened}:
                level = now[key]
                if unlisted.get(level, 0) > 0:
                    unlisted[level] -= 1
        gone = len(missing) + sum(unlisted.values())
        return None, (dict(count=gone, after_complete_read=True) if gone else None)
    for entry in missing[MAX_CARRIED:]:
        level = _level(entry['finding'])
        unlisted[level] = unlisted.get(level, 0) + 1
    if not missing and not unlisted:
        return None, None
    carried = dict(findings=missing[:MAX_CARRIED], total=len(missing[:MAX_CARRIED]) + sum(unlisted.values()))
    if unlisted:
        carried['severities'] = dict(sorted(unlisted.items()))
    return carried, None


def drop_carried(check, *, folder=None):
    """After `accept`, a new baseline or `learn`, earlier findings are no longer open: take them off the kept result
    (the result itself stays). Returns whether there were any."""
    path = _folder(folder) / f'{check}.json'
    record = _previous(path)
    if not isinstance(record, dict) or 'carried' not in record:
        return False
    record.pop('carried')
    data = json.dumps(record, sort_keys=True, default=str)
    if check in SEEN_CHECKS:
        with _locked(check, folder):
            _write(check, data, _folder(folder))
    else:
        _write(check, data, _folder(folder))
    return True


def _write(check, data, target):
    handle, temporary = tempfile.mkstemp(prefix=f'.{check}-', dir=target)
    try:
        os.fchmod(handle, 0o600)
        with os.fdopen(handle, 'w', encoding='utf-8') as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, target / f'{check}.json')
    except BaseException:
        if os.path.exists(temporary):
            os.unlink(temporary)
        raise
    return target / f'{check}.json'


# The listener and web-root watches neither keep a check's result nor feed the response engine. What they see is
# appended to a log of its own beside the check's result: `CHECK-seen.jsonl`, one finding a line. Appending never
# reads or rewrites anything, so a check that runs meanwhile cannot lose it, and a check, failed or not, only ever
# replaces its own result. The report reads both. `accept` or a new baseline clears both.
SEEN_CHECKS = ('listeners', 'webroot')
MAX_SEEN_BYTES = 8 * 1024 * 1024        # beyond this a watch's findings are no longer added; the count says "at least"
_SEEN_FULL = MAX_SEEN_BYTES // 2       # beyond this only each finding's severity is added, so it is still counted
# Added by a watch when it sends a finding, not part of what was found: left out when telling findings apart.
EMISSION_KEYS = frozenset({'detected_at', 'live'})


def seen_path(check, folder=None):
    return _folder(folder) / f'{check}-seen.jsonl'


def identity(finding):
    """A finding as found, without what a watch adds when it sends it: the same finding from a check and a watch
    reads the same."""
    return json.dumps({k: v for k, v in finding.items() if k not in EMISSION_KEYS}, sort_keys=True, default=str)


def add_seen(check, found, *, folder=None, now=None):
    """Append what a live watch just saw to its log (one line, O_APPEND: atomic; only the log's last byte is read)."""
    if check not in SEEN_CHECKS:
        raise ResultError(f'{check} is not a watch whose findings are kept')
    _folder(folder).mkdir(mode=0o700, parents=True, exist_ok=True)
    return _append_seen(check, dict(at=now or _now(), finding=found), folder)


@contextmanager
def _locked(check, folder=None):
    """An exclusive lock for `check`'s result, held across reading, moving and replacing it."""
    if fcntl is None:
        raise ResultError(f'keeping the {check} result needs file locking (fcntl), which this system lacks')
    fd = os.open(_folder(folder) / f'.{check}.lock', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def _append_seen(check, entry, folder=None):
    # Nonblocking, so a pipe put in the log's place is refused (then by its type), not waited on.
    fd = os.open(seen_path(check, folder),
                 os.O_RDWR | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise ResultError(f'{check}-seen.jsonl must be a mode-600 file owned by you')
        if info.st_size >= MAX_SEEN_BYTES:
            return False
        if info.st_size >= _SEEN_FULL and 'finding' in entry:
            entry = dict(at=entry['at'], severity=str(entry['finding'].get('severity') or '').upper())
        line = (json.dumps(entry, sort_keys=True, default=str) + '\n').encode()
        if info.st_size and os.pread(fd, 1, info.st_size - 1) != b'\n':
            # A line a full disk or a crash cut short is left as it is, and skipped when read: this finding starts
            # a line of its own, not glued to that one and skipped with it.
            line = b'\n' + line
        if os.write(fd, line) < len(line):
            # A full disk writes what fits and raises nothing: say so, as the next write would.
            raise OSError(errno.ENOSPC, f'{check}-seen.jsonl: the disk is full; a finding was cut short')
        return True
    finally:
        os.close(fd)


def _move_watch_record(check, folder=None):
    """Findings a watch kept, before its own log, in the check's result (marked seen_by_watch): moved to the log,
    with when, before a check replaces that result. They were not reviewed, so they are not dropped."""
    try:
        prior = _read(_folder(folder) / f'{check}.json')
    except (ResultError, OSError):
        return 0
    if not (prior and isinstance(prior.get('result'), dict) and prior['result'].get('seen_by_watch')):
        return 0
    at = prior.get('at') or _now()
    # A mark of what was moved: a result moved once (before a failed write) is not moved again.
    mark = hashlib.sha256(json.dumps(prior, sort_keys=True, default=str).encode()).hexdigest()
    log = _read_seen(seen_path(check, folder))      # as safely as the report reads it: no links, pipes or excess
    if log and f'"moved": "{mark}"' in log[0]:
        return 0
    kept = [f for f in prior['result'].get('findings', []) if isinstance(f, dict)]
    moved = sum(1 for f in kept if _append_seen(check, dict(at=at, finding=f), folder))
    # Those it counted but no longer kept in full: their severities, so the count stays.
    listed = {}
    for f in kept:
        level = str(f.get('severity') or '').upper()
        listed[level] = listed.get(level, 0) + 1
    for level, count in (prior.get('severities') or {}).items():
        for _ in range(max(0, int(count) - listed.get(level, 0)) if isinstance(count, int) else 0):
            if not _append_seen(check, dict(at=at, severity=level), folder):
                break
            moved += 1
    _append_seen(check, dict(at=at, moved=mark), folder)
    return moved


def _read_seen(path):
    """(text, size) of a watch's log, or None when there is none. Only a mode-600 regular file you own is read,
    never through a link or as a pipe, and only a little past MAX_SEEN_BYTES of it."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        return None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise ResultError(f'{path} must be a mode-600 file owned by you')
        raw = b''
        while len(raw) <= MAX_SEEN_BYTES:
            chunk = os.read(fd, 1 << 20)
            if not chunk:
                break
            raw += chunk
    finally:
        os.close(fd)
    return raw.decode('utf-8', 'replace'), info.st_size


def seen(check, *, folder=None):
    """What the watch saw since the last accept: the latest MAX_FINDINGS in full, with when it saw each (`times`),
    every one counted; or None."""
    log = _read_seen(seen_path(check, folder))
    if log is None:
        return None
    text, size = log
    entries = []
    for line in text.splitlines():
        try:
            entry = json.loads(line)
        except ValueError:
            continue                    # a line cut short by a full disk or a crash
        if isinstance(entry, dict) and ('finding' in entry or 'severity' in entry):     # not a mark of a move
            entries.append(entry)
    # In the order they were seen, not written: findings moved from an earlier version are older than what the
    # watch may have appended before the first check.
    entries.sort(key=lambda entry: str(entry.get('at') or ''))
    findings, times, severities, total, last = [], [], {}, 0, None
    for entry in entries:
        finding = entry.get('finding')
        level = str((finding.get('severity') if isinstance(finding, dict) else entry.get('severity')) or '').upper()
        severities[level] = severities.get(level, 0) + 1
        total += 1
        last = entry.get('at') or last
        if isinstance(finding, dict):
            findings.append(finding)
            times.append(entry.get('at'))
    if not total:
        return None
    return dict(findings=findings[-MAX_FINDINGS:], times=times[-MAX_FINDINGS:], total=total, severities=severities, at=last,
                at_least=size >= MAX_SEEN_BYTES)


def forget(check, *, folder=None):
    """Clear `check`'s kept result and what its watch saw: after `accept` or a new baseline, neither is what to
    review now."""
    removed = False
    for path in (_folder(folder) / f'{check}.json', seen_path(check, folder)):
        try:
            os.unlink(path)
            removed = True
        except FileNotFoundError:
            pass
    return removed


def _read(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        return None
    try:
        info = os.fstat(fd)
        # Written by this account only: a result someone else could write could hide a finding.
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise ResultError(f'{path} must be a mode-600 file owned by you')
        raw = os.read(fd, MAX_BYTES + 1)
    finally:
        os.close(fd)
    try:
        value = json.loads(raw)
    except (ValueError, RecursionError):
        raise ResultError(f'{path} is not valid JSON') from None
    result = value.get('result') if type(value) is dict else None
    # The parts the report counts and lists: a record changed by hand or by someone else is that check's error,
    # not a traceback that ends the whole report.
    if type(value) is not dict or value.get('schema') != SCHEMA or type(value.get('findings', 0)) is not int or \
            (type(result) is dict and any(type(result.get(key, [])) is not list for key in ('findings', 'suspicious'))) \
            or ('carried' in value and (type(value['carried']) is not dict
                                        or type(value['carried'].get('findings')) is not list
                                        or type(value['carried'].get('total')) is not int
                                        or type(value['carried'].get('severities', {})) is not dict)):
        raise ResultError(f'{path} has an unsupported format')
    return value


def last(check, *, folder=None):
    """One check's latest record, dict(error=...) when it cannot be trusted, or None when it never ran."""
    if check not in NAMES:
        raise ResultError(f'{check} is not a check whose results are kept')
    try:
        return _read(_folder(folder) / f'{check}.json')
    except (ResultError, OSError) as exc:
        return dict(check=check, error=str(exc) if isinstance(exc, ResultError)
                    else f'{check}.json cannot be read: {exc.strerror or exc}')


def latest(*, folder=None):
    """{check: its latest record, or dict(error=...) when the record cannot be trusted}; checks never run are
    absent."""
    found = {}
    for name in NAMES:
        try:
            record = _read(_folder(folder) / f'{name}.json')
        except (ResultError, OSError) as exc:
            # One result that cannot be read (a link, no permission) is that check's error, not the report's end.
            record = dict(check=name, error=str(exc) if isinstance(exc, ResultError)
                          else f'{name}.json cannot be read: {exc.strerror or exc}')
        if name in SEEN_CHECKS:
            try:
                watched = seen(name, folder=folder)
            except (ResultError, OSError) as exc:
                watched = dict(error=str(exc) if isinstance(exc, ResultError) else f'{name}-seen.jsonl cannot be read')
            if watched is not None:
                record = dict(record) if record is not None else dict(schema=SCHEMA, check=name, at=watched.get('at'),
                                                                     exit_code=None, ran=None, findings=0, result=None)
                record['seen'] = watched
        if record is not None:
            found[name] = record
    return found
