"""`megalodon pressure check`: is this machine being asked for more connections or packets than it can take?

Linux counts what it could not serve. This reads those counters, compares them with the last run and names what rose. It
captures nothing, needs no root and costs next to nothing, so it still answers while a flood drowns packet capture:

``PRESSURE_SYN_QUEUE``     MEDIUM  half-open connections overflowed: SYN cookies were sent, or requests were dropped
``PRESSURE_ACCEPT_QUEUE``  MEDIUM  a program did not take finished connections as fast as they came
``PRESSURE_UDP_DROPPED``   LOW     UDP arrived faster than programs read it
``PRESSURE_CPU_DROPPED``   LOW     packets were dropped before any program, or a capture, could see them

The counters say that something was too much, not who sent it or why: a flood, a busy day and a program that hangs all
raise them. Nothing is sent, blocked or changed. The counters are those of the network namespace it runs in: a
container has its own.
"""
from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import stat

from .clock_quality import boot_id

SCHEMA = 'megalodon-pressure-state-v1'
REPORT_SCHEMA = 'megalodon-pressure-v1'
DEFAULT_STATE = '~/.local/state/megalodon/pressure.json'
MAX_PROC_BYTES = 1 << 20
MAX_STATE_BYTES = 64 * 1024
# What each counter means, where it is, and its name there.
COUNTERS = {
    'syn_cookies_sent': ('netstat', 'TcpExt', 'SyncookiesSent', 'connection requests answered without room to '
                                                                'remember them (SYN cookies)'),
    'syn_queue_dropped': ('netstat', 'TcpExt', 'TCPReqQFullDrop', 'connection requests dropped with the queue full'),
    'accept_queue_overflows': ('netstat', 'TcpExt', 'ListenOverflows', 'finished connections no program took in time'),
    'listen_drops': ('netstat', 'TcpExt', 'ListenDrops', 'connections dropped by a listening program\'s socket'),
    'udp_receive_errors': ('snmp', 'Udp', 'RcvbufErrors', 'UDP packets dropped because no program read them in time'),
    'cpu_queue_drops': ('softnet_stat', '', '', 'packets dropped before any program saw them'),
}
# Rule: (severity, the counters that count toward it, the least rise since the last run, techniques, what to do).
RULES = {
    'PRESSURE_SYN_QUEUE': ('MEDIUM', ('syn_cookies_sent', 'syn_queue_dropped'), 1000, ['T1499.001'],
                           'More connections were asked for than were finished: a SYN flood does this, and so can a '
                           'very busy hour. Check that your services answer, and look for DISTRIBUTED_SYN_FLOOD.'),
    'PRESSURE_ACCEPT_QUEUE': ('MEDIUM', ('accept_queue_overflows',), 100, ['T1499'],
                              'A program could not take connections as fast as they came. See which service is slow or '
                              'hangs (ss -ltn shows a full Recv-Q), then whether it is asked for too much.'),
    'PRESSURE_UDP_DROPPED': ('LOW', ('udp_receive_errors',), 10_000, ['T1498'],
                             'UDP came faster than a program read it: a flood, a fast stream, or a busy program.'),
    'PRESSURE_CPU_DROPPED': ('LOW', ('cpu_queue_drops',), 10_000, ['T1498'],
                             'Packets were lost before any program saw them, so a packet capture on this machine is '
                             'incomplete too.'),
}


class PressureError(ValueError):
    pass


def _now():
    return datetime.now(timezone.utc)


def _read(root, name, gaps):
    path = os.path.join(root, 'proc/net', name)
    try:
        with open(path, 'rb') as stream:
            return stream.read(MAX_PROC_BYTES).decode('ascii', 'replace')
    except OSError as exc:
        gaps.append(f'/proc/net/{name}: {exc.strerror}')
        return ''


def _pairs(text):
    """{group: {name: value}} of a file whose lines come in pairs, the names and then the values."""
    out, lines = {}, text.splitlines()
    for heads, numbers in zip(lines[::2], lines[1::2], strict=False):
        names, values = heads.split(), numbers.split()
        if names and values and names[0] == values[0] and len(names) == len(values):
            out[names[0].rstrip(':')] = {n: int(v) for n, v in zip(names[1:], values[1:], strict=True)
                                         if v.isascii() and v.isdigit()}
    return out


def counters(root='/'):
    """The counters as they are now, and what could not be read. One this kernel does not keep is a gap, not a 0."""
    gaps, found = [], {}
    files = {name: _pairs(_read(root, name, gaps)) for name in ('netstat', 'snmp')}
    for name, (file, group, field, _meaning) in COUNTERS.items():
        if file == 'softnet_stat':
            try:
                found[name] = sum(int(line.split()[1], 16) for line in _read(root, file, gaps).splitlines())
            except (IndexError, ValueError):
                gaps.append('/proc/net/softnet_stat: not in the expected format')
            continue
        value = files[file].get(group, {}).get(field)
        if value is None:
            if files[file]:
                gaps.append(f'/proc/net/{file}: this kernel gives no {group} {field}')
        else:
            found[name] = value
    if gaps and any('softnet_stat: ' in gap for gap in gaps):
        found.pop('cpu_queue_drops', None)
    return found, gaps


def _namespace(root):
    try:
        return os.readlink(os.path.join(root, 'proc/self/ns/net'))
    except OSError:
        return None


def _load(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise PressureError(f'{path} cannot be opened: {exc.strerror}') from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise PressureError(f'{path} must be a mode-600 file owned by you')
        raw = os.read(fd, MAX_STATE_BYTES + 1)
    finally:
        os.close(fd)
    try:
        value = json.loads(raw)
        if value['schema'] != SCHEMA or not all(
                name in COUNTERS and type(count) is int and count >= 0 for name, count in value['counters'].items()):
            raise ValueError
        value['at'] = datetime.fromisoformat(value['at'])
        if value['at'].tzinfo is None:
            raise ValueError
        value['boot_id'], value['namespace']
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        raise PressureError(f'{path} is not a record of the last pressure check; remove it to start again') from None
    return value


def check(state=DEFAULT_STATE, *, root='/', record=True, now=None):
    """What rose since the last run, and the findings for it. The first run, and the first after a restart, only
    write down where the counters stand."""
    path, now = Path(state).expanduser(), now or _now()
    old, (new, gaps) = _load(path), counters(root)
    if not new:
        raise PressureError('no counters could be read: ' + '; '.join(gaps))
    boot, namespace = boot_id(root), _namespace(root)
    since, note = None, None
    if old is None:
        note = 'First run: the counters are written down, and the next run says what rose.'
    elif boot is None or old['boot_id'] != boot or old['namespace'] != namespace:
        note = 'This machine restarted since the last run, or this is another container: the counters began again.'
    elif any(new[name] < old['counters'].get(name, 0) for name in new):
        note = 'A counter is lower than at the last run, so they began again.'
    else:
        since = old['at']
    rose = {} if since is None else {name: new[name] - old['counters'][name] for name in new if name in old['counters']}
    findings = []
    seconds = None if since is None else max(0, int((now - since).total_seconds()))
    for rule, (severity, names, least, techniques, action) in RULES.items():
        parts = {name: rose[name] for name in names if rose.get(name)}
        if sum(parts.values()) < least:
            continue
        detail = '; '.join(f'{count} {COUNTERS[name][3]}' for name, count in parts.items())
        findings.append(dict(rule_id=rule, severity=severity, subject='this machine', techniques=techniques,
                             detail=f'{detail}, since the last run {seconds} s ago', rose=parts, threshold=least,
                             seconds=seconds, action=action))
    if record:
        from .timeline import TimelineError, write_private
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            write_private(path, json.dumps(dict(schema=SCHEMA, at=now.isoformat(), boot_id=boot, namespace=namespace,
                                                counters=new), indent=2, sort_keys=True))
        except TimelineError as exc:
            raise PressureError(str(exc)) from None
    return dict(schema=REPORT_SCHEMA, action='check', state=str(path), recorded=record, checked_at=now.isoformat(),
                compared_with=None if since is None else since.isoformat(), counters=new, rose=rose,
                findings=findings, gaps=gaps, **({'note': note} if note else {}))
