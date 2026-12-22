"""Clock quality: whether the host clock is synchronized, from where, and whether it stepped between checks.

Every finding, log line and evidence bundle MEGALODON keeps is stamped with the wall clock. A clock that is not
synchronized, or that jumped, makes those stamps uncertain: a log line can appear to come before the event that
caused it, and an attacker who sets the clock back can make new activity look old. `megalodon clock check`:

* reads the synchronization state the kernel keeps (adjtimex with no changes, as `timedatectl` does), and which
  daemon keeps it: chrony (`chronyc -n -c tracking`, a read-only query), systemd-timesyncd (its
  ``/run/systemd/timesync/synchronized`` flag and configured servers) or ntpd;
* compares the wall clock with ``CLOCK_BOOTTIME``, which counts time since boot (suspend included) and cannot be
  set, against the previous check of the same boot: a difference larger than the kernel can slew in that time is a
  step, reported in both directions with its size;
* appends the interval since the previous check to a quality log, labelled ``synchronized``, ``unsynchronized``,
  ``stepped`` or ``unknown``. `megalodon timeline` and `megalodon report` read that log and label each event and
  finding recorded in an uncertain interval.

A source that cannot be read is a gap, never a pass. Read-only: nothing here sets the clock or changes a daemon.
"""
from __future__ import annotations

from bisect import bisect_right
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile
import time

SCHEMA = 'megalodon-clock-v1'
REPORT_SCHEMA = 'megalodon-clock-report-v1'
LOG_SCHEMA = 'megalodon-clock-interval-v1'
DEFAULT_STATE = '~/.local/state/megalodon/clock.json'
DEFAULT_LOG = '~/.local/state/megalodon/clock-quality.jsonl'
MAX_STATE_BYTES = 64 * 1024
MAX_LOG_BYTES = 4 * 1024 * 1024        # past this the log is moved to .1 and a new one started
MAX_LOG_LINES = 100_000
# The kernel slews an NTP-disciplined clock by at most 500 parts per million; anything beyond that, plus a second
# for the time the check itself takes, was a step.
SLEW_PPM = 500
STEP_ALLOWANCE = 1.0
QUALITIES = ('synchronized', 'unsynchronized', 'stepped', 'unknown')
# Worst first: an interval labelled by two readings takes the worse.
WORST = ('stepped', 'unsynchronized', 'unknown', 'synchronized')
TIME_ERROR = 5                          # adjtimex: the clock is not synchronized
CHRONYC_TIMEOUT = 5
DAEMONS = ('chronyd', 'systemd-timesyncd', 'ntpd', 'ntpsec', 'openntpd')

RULES = {
    'CLOCK_STEPPED_BACK': ('HIGH', [], 'The wall clock moved backwards between two checks by more than the kernel can '
                                       'slew it. Times recorded around the step overlap earlier ones, and setting the '
                                       'clock back is one way to make new activity look old.'),
    'CLOCK_STEPPED_FORWARD': ('MEDIUM', [], 'The wall clock jumped forward between two checks by more than the kernel '
                                            'can slew it. A first synchronization after boot does this; so does a '
                                            'clock set by hand.'),
    'CLOCK_SYNC_LOST': ('MEDIUM', [], 'The clock was synchronized at the previous check and is not now. Times '
                                      'recorded from here on may drift.'),
}


class ClockError(ValueError):
    pass


def _iso(seconds):
    return datetime.fromtimestamp(seconds, timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.%fZ')[:-4] + 'Z'


def _finding(rule, subject, detail, **extra):
    severity, techniques, summary = RULES[rule]
    return dict(rule_id=rule, severity=severity, techniques=list(techniques), subject=subject, detail=detail,
                summary=summary, **extra)


# ------------------------------------------------------------------ reading the clock

def _read_text(path, limit=65536):
    try:
        with open(path, 'rb') as handle:
            return handle.read(limit).decode('utf-8', 'replace')
    except OSError:
        return None


def kernel_state():
    """'synchronized', 'unsynchronized' or None, from adjtimex(2) with modes 0, which only reads."""
    try:
        import ctypes
        libc = ctypes.CDLL(None, use_errno=True)
        adjtimex = libc.adjtimex
    except (OSError, AttributeError):
        return None
    # struct timex is under 256 bytes on every Linux architecture; modes, its first field, is zero: read only.
    buffer = ctypes.create_string_buffer(512)
    state = adjtimex(buffer)
    if state < 0:
        return None
    return 'unsynchronized' if state == TIME_ERROR else 'synchronized'


def running_daemons(root='/'):
    """Names from DAEMONS of programs running now, read from /proc/*/comm."""
    proc = os.path.join(root, 'proc')
    found = set()
    try:
        entries = os.listdir(proc)
    except OSError:
        return None
    for entry in entries:
        if not entry.isdigit():
            continue
        name = (_read_text(os.path.join(proc, entry, 'comm'), 64) or '').strip()
        # /proc/PID/comm keeps 15 characters: systemd-timesyncd shows as systemd-timesyn.
        for daemon in DAEMONS:
            if name and daemon[:15] == name:
                found.add(daemon)
    return sorted(found)


def parse_chronyc_tracking(text):
    """{source, stratum, offset_seconds, leap, state} from `chronyc -n -c tracking` (one CSV line), or None."""
    line = (text or '').strip().splitlines()
    fields = line[0].split(',') if line else []
    if len(fields) < 14:
        return None
    try:
        stratum, offset = int(fields[2]), float(fields[4])
    except ValueError:
        return None
    leap = fields[13].strip()
    state = 'unsynchronized' if leap.lower().startswith('not sync') or stratum in (0, 16) else 'synchronized'
    return dict(source=fields[1].strip() or None, stratum=stratum, offset_seconds=offset, leap=leap, state=state)


def _chronyc(run):
    program = shutil.which('chronyc')
    if program is None:
        return None, 'chronyd runs but chronyc is not installed: its source was not read'
    try:
        done = run([program, '-n', '-c', 'tracking'], capture_output=True, text=True, timeout=CHRONYC_TIMEOUT,
                   check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        return None, f'chronyc tracking could not be read: {exc}'
    parsed = parse_chronyc_tracking(done.stdout) if done.returncode == 0 else None
    if parsed is None:
        return None, 'chronyc tracking gave no readable answer (chronyd may refuse this account)'
    return parsed, None


def timesyncd_servers(root='/'):
    """NTP= and FallbackNTP= servers in effect from timesyncd.conf and its drop-ins, merged as systemd does.

    Drop-ins from /etc, /run, /usr/local/lib and /usr/lib are sorted together by file name, and a file in an earlier
    folder hides one of the same name in a later folder. Each assignment adds to the list and an empty one resets
    it (timesyncd.conf(5))."""
    main = os.path.join(root, 'etc/systemd/timesyncd.conf')
    if not os.path.exists(main):
        main = os.path.join(root, 'usr/lib/systemd/timesyncd.conf')
    chosen = {}
    for folder in ('etc/systemd/timesyncd.conf.d', 'run/systemd/timesyncd.conf.d',
                   'usr/local/lib/systemd/timesyncd.conf.d', 'usr/lib/systemd/timesyncd.conf.d'):
        try:
            names = os.listdir(os.path.join(root, folder))
        except OSError:
            continue
        for name in names:
            if name.endswith('.conf') and name not in chosen:
                chosen[name] = os.path.join(root, folder, name)
    servers = dict(ntp=None, fallback=None)
    for path in [main] + [chosen[n] for n in sorted(chosen)]:
        for line in (_read_text(path) or '').splitlines():
            match = re.match(r'\s*(NTP|FallbackNTP)\s*=\s*(.*?)\s*$', line)
            if match:
                key = 'ntp' if match.group(1) == 'NTP' else 'fallback'
                values = match.group(2).split()
                servers[key] = (servers[key] or []) + values if values else []
    return servers


def synchronization(root='/', *, run=subprocess.run, kernel=kernel_state, daemons=None):
    """What can be read about synchronization: the state, which reading decided it, the daemon and its source."""
    gaps = []
    daemons = running_daemons(root) if daemons is None else daemons
    if daemons is None:
        gaps.append('the running programs could not be listed: which daemon keeps the clock is unknown')
        daemons = []
    result = dict(state='unknown', basis=None, daemons=daemons, source=None)
    state = kernel()
    if state:
        result.update(state=state, basis='kernel (adjtimex)')
    else:
        gaps.append('the kernel\'s synchronization state could not be read')
    if 'chronyd' in daemons:
        tracking, gap = _chronyc(run)
        if gap:
            gaps.append(gap)
        else:
            result.update(source=tracking['source'], stratum=tracking['stratum'],
                          offset_seconds=tracking['offset_seconds'], leap=tracking['leap'])
            if result['basis'] is None:
                result.update(state=tracking['state'], basis='chronyc tracking')
    if 'systemd-timesyncd' in daemons:
        flag = os.path.join(root, 'run/systemd/timesync/synchronized')
        result['timesyncd_synchronized_flag'] = os.path.exists(flag)
        result['configured_servers'] = timesyncd_servers(root)
        if result['basis'] is None:
            # The flag is written when timesyncd first synchronizes and removed at boot; its absence alone is
            # not a reading that the clock is unsynchronized (older versions never write it).
            if result['timesyncd_synchronized_flag']:
                result.update(state='synchronized', basis='systemd-timesyncd flag')
            else:
                gaps.append('systemd-timesyncd has not written its synchronized flag: its state is unknown')
        if result['source'] is None:
            gaps.append('systemd-timesyncd does not name its current server in a file; only the configured servers '
                        'are shown')
    if any(d in daemons for d in ('ntpd', 'ntpsec', 'openntpd')) and result['source'] is None:
        gaps.append('ntpd runs: its current source is not read')
    if not daemons:
        gaps.append('no time synchronization daemon (chronyd, systemd-timesyncd, ntpd) is running')
    return result, gaps


def boot_id(root='/'):
    text = _read_text(os.path.join(root, 'proc/sys/kernel/random/boot_id'), 128)
    return text.strip() if text else None


def clocks():
    """(CLOCK_BOOTTIME, wall clock) read back to back."""
    boottime = time.clock_gettime(getattr(time, 'CLOCK_BOOTTIME', time.CLOCK_MONOTONIC))
    return boottime, time.time()


# ------------------------------------------------------------------ state and log

def _private_read(path, limit, what):
    path = Path(path).expanduser()
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise ClockError(f'{what} {path} cannot be opened: {exc.strerror}') from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise ClockError(f'{what} {path} must be a mode-600 file owned by you')
        return os.read(fd, limit + 1)
    finally:
        os.close(fd)


def read_state(path=DEFAULT_STATE):
    raw = _private_read(path, MAX_STATE_BYTES, 'clock state')
    if raw is None:
        return None
    try:
        value = json.loads(raw)
    except (ValueError, RecursionError):
        raise ClockError('clock state is not valid JSON; remove it to start again') from None
    numbers = ('boottime', 'realtime')
    if type(value) is not dict or value.get('schema') != SCHEMA or \
            any(type(value.get(k)) not in (int, float) for k in numbers) or \
            type(value.get('boot_id')) not in (str, type(None)) or value.get('sync') not in QUALITIES:
        raise ClockError('clock state is not a MEGALODON clock state; remove it to start again')
    return value


def _write_state(path, value):
    path = Path(path).expanduser()
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    handle, temporary = tempfile.mkstemp(prefix='.clock-', dir=path.parent)
    try:
        os.fchmod(handle, 0o600)
        with os.fdopen(handle, 'w', encoding='utf-8') as stream:
            json.dump(value, stream, sort_keys=True)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    except BaseException:
        if os.path.exists(temporary):
            os.unlink(temporary)
        raise


def _append_log(path, record):
    path = Path(path).expanduser()
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        if path.stat().st_size > MAX_LOG_BYTES:
            os.replace(path, path.with_name(path.name + '.1'))
    except FileNotFoundError:
        pass
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        os.write(fd, (json.dumps(record, sort_keys=True) + '\n').encode('utf-8'))
    finally:
        os.close(fd)


def read_intervals(path=DEFAULT_LOG):
    """The labelled intervals in the quality log and its rotated copy, oldest first; None when neither exists."""
    path = Path(path).expanduser()
    found, any_file = [], False
    for one in (path.with_name(path.name + '.1'), path):
        try:
            raw = _private_read(one, MAX_LOG_BYTES * 2, 'clock quality log')
        except ClockError:
            continue
        if raw is None:
            continue
        any_file = True
        for line in raw.decode('utf-8', 'replace').splitlines()[-MAX_LOG_LINES:]:
            try:
                item = json.loads(line)
            except (ValueError, RecursionError):
                continue
            if type(item) is dict and item.get('schema') == LOG_SCHEMA and item.get('quality') in QUALITIES and \
                    type(item.get('from')) in (int, float) and type(item.get('to')) in (int, float):
                found.append(item)
    return found if any_file else None


def worst(labels):
    """The worst of some quality labels; None when there are none."""
    labels = set(labels)
    return next((q for q in WORST if q in labels), None)


def labeller(intervals):
    """A function giving the clock quality at a moment (seconds since the epoch, as the wall clock recorded it): the
    worst label of every interval that covers it, or 'unknown' when no interval does.

    A time kept in whole seconds stands for that whole second: a check and a clock check often start on the same
    timer tick, and one recorded just after a reading must not take the label of the interval that ended there."""
    spans = {}
    for quality in WORST:
        merged = []
        for start, end in sorted((i['from'], i['to']) for i in intervals if i['quality'] == quality):
            if merged and start <= merged[-1][1]:
                merged[-1][1] = max(merged[-1][1], end)
            else:
                merged.append([start, end])
        spans[quality] = [m[0] for m in merged], [m[1] for m in merged]

    def label(moment):
        until = moment + 1 if moment == int(moment) else moment
        for quality, (starts, ends) in spans.items():
            # Spans of one label are apart and in order: only the last to start by then can cover the moment.
            index = bisect_right(starts, until) - 1
            if index >= 0 and ends[index] >= moment:
                return quality
        return 'unknown'
    return label


def quality_at(moment, intervals):
    """The clock quality at one `moment`, as `labeller` gives it. None when no log was kept."""
    return None if intervals is None else labeller(intervals)(moment)


# ------------------------------------------------------------------ the check

def step_allowance(elapsed):
    return STEP_ALLOWANCE + abs(elapsed) * SLEW_PPM / 1_000_000


def measure_step(previous, now_boottime, now_realtime):
    """Seconds the wall clock moved beyond what CLOCK_BOOTTIME says passed (negative: backwards), and the elapsed
    boot time; the step is None while it is within what slewing explains."""
    elapsed = now_boottime - previous['boottime']
    moved = now_realtime - previous['realtime']
    difference = moved - elapsed
    return (difference if abs(difference) > step_allowance(elapsed) else None), elapsed


def _interval_quality(previous_sync, current_sync, step, comparable):
    if step is not None:
        return 'stepped'
    labels = {previous_sync, current_sync} if comparable else {'unknown', current_sync}
    return next(q for q in WORST if q in labels)


def check(state=DEFAULT_STATE, log=DEFAULT_LOG, *, root='/', reading=None, sync=None, record=True):
    """Read the clock, compare it with the previous check of this boot, and label the interval between them.

    `reading` is (boot_id, boottime, realtime) and `sync` is (synchronization, gaps), both read from the machine
    when not given."""
    previous = read_state(state)
    if reading is None:
        boottime, realtime = clocks()
        reading = (boot_id(root), boottime, realtime)
    current_boot, boottime, realtime = reading
    sync_info, gaps = sync if sync is not None else synchronization(root)
    gaps = list(gaps)
    findings, step, elapsed = [], None, None
    comparable = False
    if previous is None:
        gaps.append('this is the first clock check here: a step can be measured from the next one on')
    elif current_boot is None or previous.get('boot_id') != current_boot:
        gaps.append('the machine restarted since the previous check (or its boot ID cannot be read): a step across '
                    'a restart cannot be measured against the boot clock')
    else:
        comparable = True
        step, elapsed = measure_step(previous, boottime, realtime)
        if step is not None:
            rule = 'CLOCK_STEPPED_BACK' if step < 0 else 'CLOCK_STEPPED_FORWARD'
            when = f"between {_iso(previous['realtime'])} and {_iso(realtime)}"
            findings.append(_finding(rule, 'clock', f"the wall clock moved {abs(step):.3f} s "
                                     f"{'backwards' if step < 0 else 'forward'} beyond the boot clock {when}",
                                     step_seconds=round(step, 6), elapsed_boot_seconds=round(elapsed, 6)))
        if previous['sync'] == 'synchronized' and sync_info['state'] == 'unsynchronized':
            findings.append(_finding('CLOCK_SYNC_LOST', 'clock', f"synchronized at {_iso(previous['realtime'])}, "
                                                                f"not synchronized at {_iso(realtime)}"))
    interval = None
    if previous is not None:
        quality = _interval_quality(previous['sync'], sync_info['state'], step, comparable)
        start = previous['realtime'] if comparable else max(previous['realtime'], realtime - boottime)
        end = realtime
        if step is not None:
            # Before the step the wall clock ran on from the previous reading; after it, it ran up to this one. A
            # backward step leaves times stamped on the first path later than this reading: the uncertain span
            # covers both paths.
            end = max(realtime, previous['realtime'] + elapsed + step_allowance(elapsed))
        interval = dict(schema=LOG_SCHEMA, quality=quality, boot_id=current_boot,
                        **{'from': min(start, realtime), 'to': max(start, end)})
        if step is not None:
            interval['step_seconds'] = round(step, 6)
    if record:
        if interval:
            _append_log(log, interval)
        _write_state(state, dict(schema=SCHEMA, boot_id=current_boot, boottime=boottime, realtime=realtime,
                                 sync=sync_info['state']))
    shown_interval = interval and dict(interval, **{'from': _iso(interval['from']), 'to': _iso(interval['to'])})
    return dict(schema=REPORT_SCHEMA, action='check', checked_at=_iso(realtime), state=str(Path(state).expanduser()),
                log=str(Path(log).expanduser()), synchronization=sync_info, boot_id=current_boot,
                interval=shown_interval, findings=findings, gaps=gaps,
                note='Times recorded while the clock was unsynchronized or around a step are labelled in '
                     '`megalodon timeline` and `megalodon report`. Nothing here changes the clock.')
