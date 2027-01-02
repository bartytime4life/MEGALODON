"""The command log from the exec trace: each program as the kernel recorded it starting, so one gone at once keeps
its arguments and folder, and records the ring buffer had no room for are logged as lost. The live tests run only
where eBPF raw tracepoints can be loaded (root, BTF, Linux 5.8+)."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import threading
import time

import pytest

from megalodon import command_log as cl
from megalodon.egress_watch import _proc_info

GONE = 4_000_000


class Clock:
    def __init__(self):
        self.now = datetime(2026, 11, 25, 12, 0, tzinfo=timezone.utc)

    def __call__(self):
        self.now += timedelta(seconds=1)
        return self.now


def traced(pid=GONE, path='/usr/bin/curl', argv=None, start=555, cut=False, cwd='/srv', login_uid=1000, session=7):
    return dict(kind='exec', pid=pid, parent=77, uid=0, gid=0, comm=os.path.basename(path), start=start, path=path,
                deleted=False, argv=argv or [path, '-s', 'http://example.invalid/'], argv_cut=cut, cwd=cwd,
                login_uid=login_uid, session=session)


BASE = Path('/proc')


def test_a_program_gone_at_once_is_recorded_from_the_kernels_record():
    entry = cl.describe_traced(BASE, traced())
    assert entry == dict(pid=GONE, ppid=77, uid=0, program='/usr/bin/curl',
                         argv=['/usr/bin/curl', '-s', 'http://example.invalid/'], cwd='/srv', login_uid=1000,
                         session=7, tty=None, start=555, exited=True)


def test_a_running_process_adds_its_terminal_and_only_that():
    me = os.getpid()
    live = _proc_info(BASE / str(me))
    record = traced(pid=me, path=live['path'], argv=live['argv'][:2], start=live['start'], cwd='/at/exec')
    entry = cl.describe_traced(BASE, record)
    assert 'exited' not in entry
    assert entry['argv'] == live['argv'][:2] and entry['cwd'] == '/at/exec', 'the kernel record, not /proc'
    # Another start time, or another program: not this process.
    for other in (dict(record, start=live['start'] + 1), dict(record, path='/usr/bin/other')):
        assert cl.describe_traced(BASE, other)['exited'] is True


# The interpreter running these tests, by its own path: `python3` from PATH may be a shim (pyenv) that runs another
# program under another name, and the command line in /proc is then not the one started.
PYTHON = sys.executable


def long_running(arguments):
    """A child that runs for a few seconds with these extra arguments, and its /proc description."""
    child = subprocess.Popen([PYTHON, '-c', 'import time; time.sleep(5)', *arguments])
    time.sleep(0.4)
    return child, _proc_info(BASE / str(child.pid))


def as_traced(child, live, argv):
    """What the trace holds: the first 512 bytes of the command line, cut, as parse decodes them."""
    raw = ('\0'.join(argv) + '\0').encode()[:512]
    return dict(traced(pid=child.pid, path=live['path'],
                       argv=[a.decode('utf-8', 'replace') for a in raw.split(b'\0') if a], start=live['start'],
                       cut=True), argv_bytes=raw)


def test_a_long_command_line_is_completed_only_from_the_same_one():
    extra = [f'part{i:03d}-' + 'x' * 40 for i in range(16)]             # past the 512 bytes read elsewhere
    child, live = long_running(extra)
    try:
        full = [PYTHON, '-c', 'import time; time.sleep(5)', *extra]
        record = as_traced(child, live, full)
        assert len('\0'.join(full)) > 512 and record['argv'] != full
        assert cl.describe_traced(BASE, record)['argv'] == full
        # Without the trace too, the whole command line is recorded.
        assert cl.describe(BASE, child.pid)['argv'] == full
        # A different start of the command line: the kernel's part is kept, marked cut.
        other = dict(record, argv=['something', 'else'], argv_bytes=b'something\0else\0')
        assert cl.describe_traced(BASE, other)['argv'] == ['something', 'else', '[cut]']
        # Gone: kept as read, marked cut.
        gone = dict(record, pid=GONE)
        assert cl.describe_traced(BASE, gone)['argv'] == record['argv'] + ['[cut]']
    finally:
        child.kill()
        child.wait()


def test_a_cut_inside_a_character_is_still_the_same_command_line():
    # The trace's 512 bytes end inside a two-byte character: decoded, it differs from the whole one.
    code = 'import time; time.sleep(5) '
    if len(('\0'.join([PYTHON, '-c', code]) + '\0').encode()) % 2 == 0:
        code += ' '                                                     # whatever the interpreter's path is
    extra = ['é' * 400, 'trailing']
    full = [PYTHON, '-c', code, *extra]
    assert len(('\0'.join(full[:3]) + '\0').encode()) % 2 == 1          # so byte 512 splits an é
    child = subprocess.Popen(full)
    try:
        time.sleep(0.4)
        live = _proc_info(BASE / str(child.pid))
        record = as_traced(child, live, full)
        assert record['argv'][-1].endswith('\ufffd')
        assert cl.describe_traced(BASE, record)['argv'] == full
    finally:
        child.kill()
        child.wait()


@pytest.mark.parametrize('joined', [False, True])
def test_a_blanked_secret_does_not_hide_that_the_command_line_was_cut(joined):
    # A value longer than is read is blanked to a short placeholder: the line still says it was cut.
    import secrets
    value = secrets.token_urlsafe(15000)                               # random, made here: about 20,000 characters
    extra = (['--token=' + value] if joined else ['--token', value]) + ['TRAILING']
    child, live = long_running(extra)
    try:
        full = [PYTHON, '-c', 'import time; time.sleep(5)', *extra]
        for entry in (cl.describe_traced(BASE, as_traced(child, live, full)), cl.describe(BASE, child.pid)):
            assert value not in str(entry) and entry['hidden'] == 1
            assert entry['argv'][-1] == '[cut]' and 'TRAILING' not in entry['argv']
    finally:
        child.kill()
        child.wait()


def test_a_command_line_longer_than_is_read_stays_cut():
    extra = ['y' * 1000 for _ in range(20)]                           # 20 KB: more than the 16 KiB read
    child, live = long_running(extra)
    try:
        full = [PYTHON, '-c', 'import time; time.sleep(5)', *extra]
        assert cl.describe_traced(BASE, as_traced(child, live, full))['argv'][-1] == '[cut]'
        assert cl.describe(BASE, child.pid)['argv'][-1] == '[cut]'
    finally:
        child.kill()
        child.wait()


def test_secrets_are_blanked_in_the_kernels_record_too():
    secret = 'Hunter' + '2pass'
    entry = cl.describe_traced(BASE, traced(path='/usr/bin/mysql', argv=['mysql', '-uroot', '-p' + secret, 'db']))
    assert secret not in str(entry) and entry['hidden'] == 1
    kept = cl.describe_traced(BASE, traced(path='/usr/bin/mysql', argv=['mysql', '-p' + secret]), redact=False)
    assert kept['argv'] == ['mysql', '-p' + secret]


class Trace:
    def __init__(self, stop, batches, dropped):
        self.stop, self.batches, self.drops, self.closed = stop, list(batches), list(dropped), False

    def wait(self, seconds):
        return True

    def drain(self):
        if not self.batches:
            self.stop.set()
            return []
        return self.batches.pop(0)

    def dropped(self):
        return self.drops.pop(0) if len(self.drops) > 1 else self.drops[0]

    def close(self):
        self.closed = True


def test_recording_from_the_trace_and_its_lost_records(tmp_path):
    paths = dict(state=tmp_path / 'state.json', log=tmp_path / 'commands.jsonl')
    key = cl.init(**paths)['key']
    stop = threading.Event()
    trace = Trace(stop, [[traced(pid=GONE), dict(kind='fork', pid=5, parent=6, start=7)],
                         [traced(pid=GONE + 1, path='/usr/bin/id', argv=['id'])], []], [0, 3, 3, 5])
    assert cl.record(stop, trace=trace, clock=Clock(), **paths) == 2
    assert trace.closed
    lines = list(cl.entries(paths['log']))
    assert [(e['kind'], e.get('program'), e.get('dropped')) for e in lines] == [
        ('start', None, None), ('exec', '/usr/bin/curl', None), ('exec', '/usr/bin/id', None),
        ('lost', None, 3), ('lost', None, 2), ('stop', None, None)]
    assert lines[0]['mode'] == 'exec trace' and lines[1]['argv'] == ['/usr/bin/curl', '-s', 'http://example.invalid/']
    report = cl.verify(key, log=paths['log'])
    assert [(f['rule_id'], f['subject']) for f in report['findings']] == [
        ('COMMAND_LOG_EVENTS_LOST', 'line:4'), ('COMMAND_LOG_EVENTS_LOST', 'line:5')]
    assert '(3 execs and forks)' in report['findings'][0]['detail']
    shown = cl.show(log=paths['log'])
    assert [row['command'] for row in shown] == ['/usr/bin/curl -s http://example.invalid/', 'id']


def test_the_command_line_falls_back_when_tracing_is_unavailable(tmp_path, monkeypatch, capsys):
    from megalodon import exec_trace
    from megalodon.cli import main
    from megalodon.connect_trace import TraceError

    def refuse():
        raise TraceError(1, 'the kernel refused the program')
    monkeypatch.setattr(exec_trace, 'ExecTrace', refuse)
    seen = {}

    def record(stop, **kw):
        seen.update(kw)
        return 0
    monkeypatch.setattr(cl, 'record', record)
    # The command sets its own stop handlers and then the program ends. Here the test run goes on,
    # so put them back: a later test that sends Ctrl+C would otherwise find it does nothing.
    before = {number: signal.getsignal(number) for number in (signal.SIGINT, signal.SIGTERM)}
    try:
        with pytest.raises(SystemExit) as exit_:
            main(['commands', 'record', '--log', str(tmp_path / 'c.jsonl'), '--state', str(tmp_path / 's.json'),
                  '--trace-execs'])
    finally:
        for number, handler in before.items():
            signal.signal(number, handler)
    assert exit_.value.code == 0 and seen['trace'] is None
    assert 'exec tracing unavailable: the kernel refused the program' in capsys.readouterr().err


# ------------------------------------------------------------- live, where eBPF can be loaded

def loaded():
    from megalodon.connect_trace import TraceError
    from megalodon.exec_trace import ExecTrace
    try:
        return ExecTrace()
    except (TraceError, OSError) as exc:
        pytest.skip(f'exec tracing cannot be loaded here: {exc}')


def test_live_programs_gone_at_once_keep_their_arguments(tmp_path):
    trace = loaded()
    paths = dict(state=tmp_path / 'state.json', log=tmp_path / 'commands.jsonl')
    key = cl.init(**paths)['key']
    stop = threading.Event()
    worker = threading.Thread(target=cl.record, args=(stop,), kwargs=dict(trace=trace, **paths), daemon=True)
    worker.start()
    tool = tmp_path / 'tool'
    shutil.copy(shutil.which('true'), tool)
    marker = f'marker-{os.getpid()}'
    try:
        time.sleep(0.5)
        for number in range(100):
            os.posix_spawn(str(tool), [str(tool), marker, str(number)], {})
        for _ in range(100):
            os.wait()
        time.sleep(1.5)
    finally:
        stop.set()
        worker.join(10)
    recorded = [e for e in cl.entries(paths['log']) if e.get('kind') == 'exec' and marker in (e.get('argv') or [])]
    assert sorted(int(e['argv'][2]) for e in recorded) == list(range(100))
    assert all(e['program'] == str(tool) and e['cwd'] == os.getcwd() for e in recorded)
    assert cl.verify(key, log=paths['log'])['findings'] == []


def test_live_records_the_ring_buffer_had_no_room_for_are_counted():
    trace = loaded()
    try:
        assert trace.dropped() == 0
        children = [subprocess.Popen(['true']) for _ in range(3500)]     # not read meanwhile: the buffer fills
        for child in children:
            child.wait()
        dropped = trace.dropped()
        pids = {child.pid for child in children}
        read = [r for r in trace.drain() if r['pid'] in pids]
    finally:
        trace.close()
    # Each child's fork and exec was either read or counted as dropped.
    execs = sum(1 for r in read if r['kind'] == 'exec')
    forks = sum(1 for r in read if r['kind'] == 'fork')
    assert dropped > 0 and dropped >= (3500 - execs) + (3500 - forks)


def test_a_running_process_adds_its_terminal():
    import pty
    leader, follower = pty.openpty()
    name = os.ttyname(follower)

    def take_terminal():                         # a new session's leader opening a terminal makes it its own
        os.close(os.open(name, os.O_RDWR))
    child = subprocess.Popen(['sleep', '2'], start_new_session=True, preexec_fn=take_terminal)
    try:
        time.sleep(0.3)
        live = _proc_info(BASE / str(child.pid))
        stat = (BASE / str(child.pid) / 'stat').read_text()
        tty = int(stat[stat.rindex(')') + 2:].split()[4])
        entry = cl.describe_traced(BASE, traced(pid=child.pid, path=live['path'], argv=live['argv'],
                                                start=live['start']))
    finally:
        child.kill()
        child.wait()
        os.close(leader)
        os.close(follower)
    assert tty and entry['tty'] == tty


def test_since_is_a_time_and_a_word_is_refused(tmp_path):
    """`--since yesterday` compared the word with each line's time and listed nothing, as if nothing had run."""
    log = tmp_path / 'commands.jsonl'
    log.write_text(''.join(json.dumps(dict(seq=n, at=at, kind='exec', program=f'/usr/bin/p{n}', argv=[f'p{n}'])) + '\n'
                           for n, at in ((1, '2026-11-19T11:59:00.000000Z'), (2, '2026-11-19T12:30:00.000000Z'))))
    log.chmod(0o600)
    assert [r['seq'] for r in cl.show(log=log)] == [1, 2]
    assert [r['seq'] for r in cl.show(log=log, since='2026-11-19T12:00')] == [2]
    assert [r['seq'] for r in cl.show(log=log, since='2026-11-19T14:00+02:00')] == [2], 'a zone is honoured'
    assert [r['seq'] for r in cl.show(log=log, since='2026-11-19')] == [1, 2]
    for word in ('yesterday', '19/11/2026', ''):
        with pytest.raises(cl.CommandLogError, match='is not a time'):
            cl.show(log=log, since=word or ' ')


@pytest.mark.parametrize('moment', ['0001-01-01T00:00+01:00', '9999-12-31T23:30-01:00'])
def test_since_outside_the_years_utc_holds_is_refused(tmp_path, moment):
    """A time that falls before year 1 or after 9999 once moved to UTC stopped `commands show` with OverflowError."""
    log = tmp_path / 'commands.jsonl'
    log.write_text(json.dumps(dict(seq=1, at='2026-11-19T11:59:00.000000Z', kind='exec', program='/usr/bin/p',
                                   argv=['p'])) + '\n')
    log.chmod(0o600)
    with pytest.raises(cl.CommandLogError, match='outside the years 1 to 9999 in UTC'):
        cl.show(log=log, since=moment)


def test_since_before_year_1000_lists_every_line(tmp_path):
    """Year 999 was written "999-...", which sorts after "2026-...": `--since 0999-01-01` listed nothing."""
    log = tmp_path / 'commands.jsonl'
    log.write_text(json.dumps(dict(seq=1, at='2026-11-19T11:59:00.000000Z', kind='exec', program='/usr/bin/p',
                                   argv=['p'])) + '\n')
    log.chmod(0o600)
    assert [r['seq'] for r in cl.show(log=log, since='0999-01-01')] == [1]
    assert [r['seq'] for r in cl.show(log=log, since='0001-01-01T00:00Z')] == [1]
