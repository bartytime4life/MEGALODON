"""Learned exec graph: a fake /proc per run, a parent whose children settle, a busy parent whose children never do,
and the Good-Turing grading between them. Every process here is a synthetic directory; no real process is read."""
from __future__ import annotations

import json
import os

import pytest

from megalodon import exec_graph as eg
from megalodon.cli import main


class FakeProc:
    def __init__(self, base):
        self.base = base / 'proc'
        self.base.mkdir(parents=True)

    def add(self, pid, ppid, path, comm=None, start=None, argv=()):
        folder = self.base / str(pid)
        folder.mkdir()
        rest = ['S', str(ppid)] + ['0'] * 17 + [str(start if start is not None else pid * 10)] + ['0'] * 5
        (folder / 'stat').write_text(f'{pid} ({comm or os.path.basename(path)}) ' + ' '.join(rest) + '\n')
        if path:
            os.symlink(path, folder / 'exe')
        (folder / 'cmdline').write_bytes(b'\0'.join(a.encode() for a in (argv or [path])) + b'\0')
        return pid

    def clear(self, keep=()):
        for folder in self.base.iterdir():
            if int(folder.name) not in keep:
                for item in folder.iterdir():
                    item.unlink()
                folder.rmdir()


@pytest.fixture
def host(tmp_path):
    proc = FakeProc(tmp_path / 'root')
    proc.add(1, 0, '/usr/lib/systemd/systemd')
    proc.add(20, 1, '/usr/sbin/cron')
    proc.add(30, 1, '/usr/bin/bash')
    return proc, str(tmp_path / 'root'), tmp_path / 'model.json'


def run(proc, root, model, children, **options):
    """One snapshot: the long-running processes plus `children` as (pid, parent pid, path)."""
    proc.clear(keep=(1, 20, 30))
    for pid, ppid, path in children:
        proc.add(pid, ppid, path)
    return eg.check(model, root=root, **options)


def settle(proc, root, model, starts=100):
    for index in range(starts):
        run(proc, root, model, [(1000 + index, 20, '/usr/bin/run-parts')])


def test_missing_mass_is_singletons_over_starts_and_never_zero():
    assert eg.missing_mass({'a': 3, 'b': 1, 'c': 1}) == (5, 2, 0.4)
    assert eg.missing_mass({'a': 200}) == (200, 0, 1 / 200)
    assert eg.grade({'a': 29}) is None                       # too little history
    assert eg.grade({'a': 40}) == 'LOW'                      # 1/40 = 0.025
    assert eg.grade({'a': 100}) == 'MEDIUM'                  # 1/100
    assert eg.grade({f'c{i}': 1 for i in range(40)}) is None  # every child new: novelty is normal here


def test_a_new_child_of_a_settled_parent_is_reported_once(host):
    proc, root, model = host
    settle(proc, root, model)
    report = run(proc, root, model, [(5000, 20, '/tmp/.x/payload'), (5001, 20, '/tmp/.x/payload')])
    [found] = report['findings']
    assert (found['rule_id'], found['severity'], found['parent'], found['child']) == (
        'EXEC_EDGE_NEW', 'MEDIUM', '/usr/sbin/cron', '/tmp/.x/payload')
    assert found['instances'] == 2 and found['parent_starts'] == 100 and found['missing_mass'] == 0.01
    again = run(proc, root, model, [(6000, 20, '/tmp/.x/payload')])
    assert again['findings'] == [] and again['new_edges'] == 0


def test_a_busy_parent_learns_without_reporting(host):
    proc, root, model = host
    for index in range(60):
        run(proc, root, model, [(2000 + index, 30, f'/usr/bin/tool{index}')])
    report = run(proc, root, model, [(3000, 30, '/usr/bin/nc')])
    assert report['findings'] == [] and report['expected_novelty'] == 1
    shown = eg.show(model)
    bash = next(r for r in shown['parents'] if r['parent'] == '/usr/bin/bash')
    assert bash == dict(parent='/usr/bin/bash', starts=61, children=61, singletons=61, missing_mass=1.0,
                        settled=False)


def test_short_history_and_a_first_run_report_nothing(host):
    proc, root, model = host
    assert run(proc, root, model, [(1000, 20, '/usr/bin/run-parts')])['findings'] == []
    settle(proc, root, model, starts=10)
    assert run(proc, root, model, [(5000, 20, '/tmp/payload')])['findings'] == []


def test_a_long_running_process_is_counted_once(host):
    _proc, root, model = host
    for _ in range(5):
        eg.check(model, root=root)
    state = json.loads(model.read_text())
    assert state['runs'] == 5
    assert state['parents']['/usr/lib/systemd/systemd'] == {'/usr/sbin/cron': 1, '/usr/bin/bash': 1}


def test_no_record_leaves_the_model_alone_and_command_lines_are_never_kept(host):
    proc, root, model = host
    proc.add(40, 30, '/usr/bin/mysql', argv=['/usr/bin/mysql', '--password=fixture-not-a-secret'])
    eg.check(model, root=root, record=False)
    assert not model.exists()
    eg.check(model, root=root)
    text = model.read_text()
    assert 'fixture-not-a-secret' not in text and '/usr/bin/mysql' in text
    assert oct(model.stat().st_mode & 0o777) == '0o600'


def test_a_kernel_name_stands_in_for_an_unreadable_path(host):
    proc, root, model = host
    proc.add(50, 30, '', comm='hidden-tool', argv=['hidden-tool'])
    report = eg.check(model, root=root)
    assert eg.load(model)['parents']['/usr/bin/bash'] == {'comm:hidden-tool': 1}
    assert any('kernel name' in gap for gap in report['gaps'])


def test_unsafe_or_malformed_models_are_refused(host):
    _proc, root, model = host
    model.write_text('{}')
    model.chmod(0o600)
    with pytest.raises(eg.GraphError, match='unsupported format'):
        eg.check(model, root=root)
    model.chmod(0o644)
    with pytest.raises(eg.GraphError, match='mode-600'):
        eg.load(model)
    model.write_text(json.dumps(dict(schema=eg.SCHEMA, runs=1, seen=[], parents={'/a': {'/b': 0}})))
    model.chmod(0o600)
    with pytest.raises(eg.GraphError, match='unsupported format'):
        eg.load(model)


def test_cli_exits_one_on_a_finding(host, capsys):
    proc, root, model = host
    settle(proc, root, model)
    proc.clear(keep=(1, 20, 30))
    proc.add(5000, 20, '/tmp/payload')
    with pytest.raises(SystemExit) as stopped:
        main(['exec-graph', 'check', '--model', str(model), '--root', root, '--no-record'])
    assert stopped.value.code == 1
    assert json.loads(capsys.readouterr().out)['findings'][0]['child'] == '/tmp/payload'
    with pytest.raises(SystemExit) as stopped:
        main(['exec-graph', 'show', '--model', str(model)])
    assert stopped.value.code == 0
    assert json.loads(capsys.readouterr().out)['parents'][0]['parent'] == '/usr/sbin/cron'


def write_log(path, lines):
    path.write_text(''.join(json.dumps(line) + '\n' for line in lines))
    path.chmod(0o600)


def test_the_command_log_supplies_every_start_and_is_read_from_where_it_stopped(tmp_path):
    log, model = tmp_path / 'commands.jsonl', tmp_path / 'model.json'
    lines = [dict(seq=1, pid=20, ppid=1, uid=0, program='/usr/sbin/cron', argv=['cron'], start=5)]
    lines += [dict(seq=2 + i, pid=100 + i, ppid=20, uid=0, program='/usr/bin/run-parts',
                   argv=['run-parts', '--token=fixture-not-a-secret'], start=10 + i) for i in range(120)]
    write_log(log, lines)
    first = eg.check(model, log=log)
    assert first['source'] == 'command log' and first['starts_counted'] == 120 and first['findings'] == []
    assert any('started before the log' in gap for gap in first['gaps'])           # cron's own parent
    assert 'fixture-not-a-secret' not in model.read_text()
    lines += [dict(seq=200, pid=900, ppid=20, uid=33, program='/tmp/.x/payload', argv=['x'], start=500),
              # pid 20 reused by a process that started later is not this child's parent
              dict(seq=201, pid=20, ppid=1, uid=0, program='/usr/bin/sleep', argv=['sleep'], start=600),
              dict(seq=202, pid=901, ppid=20, uid=0, program='/usr/bin/id', argv=['id'], start=550)]
    write_log(log, lines)
    second = eg.check(model, log=log)
    assert [(f['parent'], f['child'], f['severity'], f['uids']) for f in second['findings']] == [
        ('/usr/sbin/cron', '/tmp/.x/payload', 'MEDIUM', [33])]
    assert second['starts_counted'] == 1 and eg.load(model)['log_seq'] == 202
    assert eg.check(model, log=log)['new_starts'] == 0


def test_a_missing_command_log_is_a_gap(tmp_path):
    report = eg.check(tmp_path / 'model.json', log=tmp_path / 'none.jsonl')
    assert report['findings'] == [] and any('no command log' in gap for gap in report['gaps'])


def test_a_restarted_command_log_is_read_again_from_its_start(tmp_path):
    log, model = tmp_path / 'commands.jsonl', tmp_path / 'model.json'
    lines = [dict(seq=1, pid=20, ppid=1, program='/usr/sbin/cron', start=5, key_id='first', mac='m1')]
    lines += [dict(seq=2 + i, pid=100 + i, ppid=20, uid=0, program='/usr/bin/run-parts', start=10 + i,
                   key_id='first', mac=f'm{2 + i}') for i in range(120)]
    write_log(log, lines)
    eg.check(model, log=log)
    restarted = [dict(seq=1, pid=20, ppid=1, program='/usr/sbin/cron', start=5, key_id='second', mac='n1'),
                 dict(seq=2, pid=700, ppid=20, uid=0, program='/bin/sh', start=9, key_id='second', mac='n2')]
    write_log(log, restarted)
    report = eg.check(model, log=log)
    assert [(f['parent'], f['child']) for f in report['findings']] == [('/usr/sbin/cron', '/bin/sh')]
    assert any('started over' in gap for gap in report['gaps'])
    state = eg.load(model)
    assert (state['log_seq'], state['log_key_id'], state['log_mac']) == (2, 'second', 'n2')


def test_one_model_learns_from_one_source(host, tmp_path):
    _proc, root, model = host
    eg.check(model, root=root)
    with pytest.raises(eg.GraphError, match='learned from the running processes'):
        eg.check(model, log=tmp_path / 'commands.jsonl')


@pytest.mark.parametrize('broken', [dict(seen=[{}]), dict(log_seq=-1), dict(runs=-1), dict(log_mac=5)])
def test_a_model_with_wrong_field_types_is_refused(tmp_path, broken):
    model = tmp_path / 'model.json'
    model.write_text(json.dumps(dict(dict(schema=eg.SCHEMA, runs=1, seen=[], parents={}), **broken)))
    model.chmod(0o600)
    with pytest.raises(eg.GraphError, match='unsupported format'):
        eg.load(model)
