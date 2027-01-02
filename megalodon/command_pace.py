"""How many programs a service's account started in its busiest ten minutes around an incident. A count, not a finding.

An attack run by a program is fast: responders counted 82 commands in ten minutes in one. A rule was measured for that and
left out, because ordinary work is as fast: a monitoring pass, a build, or a web site that runs a program for each upload
starts as many under an account of its own (docs/command-log.md has the numbers). So `megalodon timeline show` gives
the count beside the incident for the reader to judge, with the lines of the command log to read. It sets no severity
and the response engine does not read it. Commands are never shown.
"""
from __future__ import annotations

from collections import Counter, deque
from datetime import datetime, timedelta, timezone
import json
import os

from . import command_log as cl

WINDOW = timedelta(minutes=10)
AROUND = timedelta(hours=1)        # looked at before the incident's first finding and after its last
MAX_ACCOUNTS = 3
JITTER = timedelta(minutes=1)     # entries this much out of order are only written late
MAX_SPAN = timedelta(days=7)       # of a longer incident, its first week
SAYS = 'A count, not a finding: monitoring, builds and busy web sites start as many'


def _time(value):
    try:
        found = datetime.fromisoformat(str(value).replace('Z', '+00:00'))
    except ValueError:
        return None
    return found if found.tzinfo else found.replace(tzinfo=timezone.utc)


def _services(passwd='/etc/passwd'):
    """{uid: name} of accounts nobody signs in with: what a service runs as. root and people are too noisy to count."""
    found = {}
    try:
        with open(passwd, encoding='utf-8', errors='replace') as stream:
            for line in stream:
                parts = line.rstrip('\n').split(':')
                if len(parts) >= 7 and parts[2].isdecimal() and int(parts[2]) and \
                        os.path.basename(parts[6]) in ('nologin', 'false'):
                    found.setdefault(int(parts[2]), parts[0])
    except OSError:
        pass
    return found


def _between(log, start, end):
    """(when, entry) of each program in the log between two times, by file, without reading files that ended before."""
    for path in cl.log_files(log):
        if path.stat().st_mtime < start.timestamp():
            continue
        for line in cl._private_read(path, 'command log').splitlines():
            try:
                entry = json.loads(line)
            except (ValueError, RecursionError):
                continue
            if isinstance(entry, dict) and entry.get('kind') == 'exec':
                when = _time(entry.get('at'))
                if when is not None and start <= when <= end:
                    yield when, entry


def busiest(entries, services):
    """For each service account, its ten minutes with the most programs, most first."""
    recent, kinds, best = {}, {}, {}
    for at, entry in entries:
        when = at
        account = services.get(entry.get('uid')) if type(entry.get('uid')) is int else None
        if account is None:
            continue
        window, programs = recent.setdefault(account, deque()), kinds.setdefault(account, Counter())
        if window and when < window[-1][0]:
            if window[-1][0] - when <= JITTER:
                when = window[-1][0]
            else:                     # the clock was set back: times before and after it do not make one window
                window.clear()
                programs.clear()
        program = str(entry.get('program'))
        window.append((when, entry.get('seq'), program))
        programs[program] += 1
        while when - window[0][0] >= WINDOW:
            old = window.popleft()[2]
            programs[old] -= 1
            if not programs[old]:
                del programs[old]
        if len(window) > best.get(account, dict(count=0))['count']:
            best[account] = dict(account=account, count=len(window), programs=len(programs),
                                 start=cl._iso(window[0][0])[:19] + 'Z', end=cl._iso(when)[:19] + 'Z',
                                 minutes=int((when - window[0][0]).total_seconds() // 60) + 1,
                                 first_line=window[0][1], last_line=entry.get('seq'))
    return sorted(best.values(), key=lambda row: (-row['count'], row['account']))[:MAX_ACCOUNTS]


def add(result, *, log=None, passwd='/etc/passwd'):
    """Give each incident of a `timeline show` result its `commands`; nothing where there is no readable command log."""
    log, services = log or cl.DEFAULT_LOG, _services(passwd)
    for row in result['incidents']:
        first, last = _time(row.get('first')), _time(row.get('last'))
        if first is None or last is None or not services:
            continue
        unnamed, cut = 0, last > first + MAX_SPAN
        start, end = first - AROUND, min(last, first + MAX_SPAN) + AROUND

        def counted(start=start, end=end):
            nonlocal unnamed
            for when, entry in _between(log, start, end):
                unnamed += bool(entry.get('gone'))
                yield when, entry
        try:
            found, kept = busiest(counted(), services), bool(cl.log_files(log))
        except (cl.CommandLogError, OSError):
            continue
        if found or (kept and cut):
            row['commands'] = dict(busiest=found, without_account=unnamed, looked_from=cl._iso(start)[:19] + 'Z',
                                   looked_to=cl._iso(end)[:19] + 'Z', complete=not cut)
    return result


def said(row):
    """The counts in sentences; nothing where none were made."""
    commands = row.get('commands')
    if not commands:
        return []
    out = [f"{b['account']} started {b['count']} program{'' if b['count'] == 1 else 's'} ({b['programs']} different) in "
           f"{b['minutes']} minute{'' if b['minutes'] == 1 else 's'} from {b['start']}, command log lines "
           f"{b['first_line']} to {b['last_line']}" for b in commands['busiest']]
    if not commands['complete']:
        out.append(f"only {commands['looked_from']} to {commands['looked_to']} was looked at. The incident goes on "
                   'after that, and what was started then is unknown: read the command log')
    if not commands['busiest']:
        return out
    lost = commands['without_account']
    return [*out, SAYS + (f'. {lost} more ended before their account could be read' if lost else '')]
