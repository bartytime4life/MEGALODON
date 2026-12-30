"""Inert subprocesses only. No capture tools, traffic, privileges or producer claims."""
import json
from pathlib import Path
import subprocess
import sys
import time

import jsonschema
import pytest

from megalodon import execution_boundary, support_config
from megalodon import zeek_projection as wire, zeek_session as session

STAMP = 1700000000
START = dict(kind='start', version='8.0.12')
END = dict(kind='end', packets=2)
CONN = dict(kind='conn', ts=STAMP, uid='C1', src='192.0.2.1', dst='192.0.2.2', sport=1234,
            dport=443, proto='tcp', duration=1, orig_pkts=1, resp_pkts=1,
            orig_ip_bytes=120, resp_ip_bytes=60)
DNS = dict(kind='dns', ts=STAMP, uid='C1', qtype=1)


def lines(*rows):
    return b''.join(json.dumps(row).encode()+b'\n' for row in rows)


@pytest.mark.parametrize('version', ['8.0.10', '8.0.12'])
def test_projection_contract(version):
    schema = Path(__file__).resolve().parents[1]/'contracts/zeek-session/v1/metadata.schema.json'
    validator = jsonschema.Draft202012Validator(json.loads(schema.read_text()),
                                                format_checker=jsonschema.FormatChecker())
    rows = [dict(START, version=version), dict(kind='progress', packets=1), CONN, DNS,
            dict(kind='http', ts=STAMP, uid='C1', trans_depth=1),
            dict(kind='ssl', ts=STAMP, uid='C1', established=False),
            dict(kind='files', ts=STAMP, seen_bytes=40, missing_bytes=0),
            dict(kind='x509', ts=STAMP, host_cert=True, client_cert=False),
            dict(kind='notice', ts=STAMP, note='Test::Example'),
            dict(kind='weird', ts=STAMP, notice=True),
            dict(kind='software', ts=STAMP, host='192.0.2.1', software_type='HTTP::Client'),
            dict(kind='known_services', ts=STAMP, host='192.0.2.2', port_num=443, port_proto='tcp'),
            END]
    for row in rows:
        validator.validate(row)
        assert not validator.is_valid(dict(row, password='not-admitted'))
    stream = wire.Projection('e'*32, STAMP, 2)
    for chunk in lines(*rows):
        stream.feed(bytes([chunk]))
    summary = stream.finish(STAMP+1)
    assert summary['protocols'] == dict.fromkeys(wire._FIELDS, 1)
    assert all(r['data']['producer'] == f'Zeek {version}, unqualified producer (#445)' for r in stream.rows)
    assert summary['addresses'] == 2
    assert summary['talkers'] == [dict(address='192.0.2.1', flows=1)]
    assert stream.rows[0]['data']['fields']['completed'] is False
    assert stream.rows[1]['data']['fields'] == {'uid': 'C1', 'qtype': 1}
    assert '$query' not in wire.POLICY


@pytest.mark.parametrize('raw', [
    lines(dict(START, version='other')), lines(START, dict(CONN, duration=50), END),
    lines(START, dict(CONN, src='fe80::1%eth0'), END), lines(START, dict(CONN, sport=True), END),
    lines(START, dict(CONN, uri='private'), END), lines(START, dict(DNS, query='hidden.test'), END),
    lines(START, DNS), lines(START, END, END), lines(START, dict(END, packets=3)),
    lines(START, dict(DNS, kind='unknown'), END), lines(START, {}, END),
    lines(START, DNS, dict(END, packets=0)), lines(START)+b'{"kind":"end","packets":1,"packets":2}\n',
    lines(START)+b'x'*2049, lines(START, END)+b'{', lines(START)+b'\xff\n',
])
def test_malformed_stream_refused(raw):
    stream = wire.Projection('e'*32, STAMP, 2)
    with pytest.raises(ValueError):
        stream.feed(raw)
        stream.finish(STAMP+1)


@pytest.fixture
def inert(tmp_path, monkeypatch):
    monkeypatch.setattr(support_config, 'interfaces', lambda: [dict(name='test0', default=True)])
    monkeypatch.setattr(session, '_readiness', lambda home: ('available', '/usr/bin/zeek'))
    monkeypatch.setattr(session, '_owned_directory', lambda p, private: p.mkdir(mode=0o700, parents=True))
    (tmp_path/'probe.py').write_text(
        'import sys,json\nassert len(sys.stdin.buffer.read()) == 24\n'
        f'print(json.dumps({START!r}))\nprint(json.dumps(dict(kind="end",packets=0)))\n')
    (tmp_path/'helper.py').write_text('print("sentinel")')
    (tmp_path/'decoder.py').write_text(
        'import sys,time,json\nassert sys.stdin.read().strip()=="sentinel"\n'
        f'print(json.dumps({START!r}))\nprint(json.dumps(dict({CONN!r}, ts=time.time(),duration=0)))\n'
        f'print(json.dumps({END!r}))\n')
    calls = []
    real = subprocess.Popen

    def fake(args, **options):
        name = {'/usr/bin/prlimit': 'decoder.py', '/usr/bin/dumpcap': 'helper.py'}[args[0]]
        if options['stdin'] == subprocess.PIPE:
            name = 'probe.py'
        child = real([sys.executable, '-I', '-B', str(tmp_path/name)], **options)
        calls.append((args, options, child))
        return child

    monkeypatch.setattr(subprocess, 'Popen', fake)
    worker = session.ZeekSession(tmp_path)
    try:
        yield worker, calls
    finally:
        worker.close()


def test_explicit_session(inert):
    worker, calls = inert
    records = []

    class Evidence:
        enabled = True

        @staticmethod
        def append_records(category, rows):
            assert category == 'sensor_logs'
            records.extend(rows)
            return len(rows)

    worker.start('test0', 60, 2000, Evidence())
    worker._thread.join(4)
    state = worker.snapshot()
    assert state['state'] == 'complete'
    assert state['packets'] == 2 and state['rows'] == state['stored'] == 1
    assert records[0]['data']['producer'] == 'Zeek 8.0.12, unqualified producer (#445)'
    assert records[0]['data']['fields']['src_ip'] == '192.0.2.1'
    assert 'sentinel' not in json.dumps(records)
    assert calls[0][0] == calls[1][0]
    assert {'--unshare-user', '--disable-userns', '--assert-userns-disabled'} <= set(calls[0][0])
    assert calls[2][0] == ['/usr/bin/dumpcap', '-i', 'test0', '-p', '-s', '0', '-q',
                           '-a', 'duration:60', '-c', '2000', '-P', '-w', '-']
    assert '--unshare-all' in calls[0][0] and calls[0][0][-3:] == ['-r', '-', '/policy.zeek']
    assert all(opt['start_new_session'] and opt['umask'] == 0o077 and
               not Path(opt['cwd']).exists() and child.poll() == 0 for _, opt, child in calls)


@pytest.mark.parametrize('cleanup_error', [True, False])
def test_stop_and_cleanup(inert, tmp_path, monkeypatch, cleanup_error):
    worker, calls = inert
    (tmp_path/'helper.py').write_text('import time\ntime.sleep(60)')
    if cleanup_error:
        clean = session._cleanup

        def fail(processes):
            clean(processes)
            if len(processes) > 1:
                raise RuntimeError

        monkeypatch.setattr(session, '_cleanup', fail)
    worker.start('test0', 300, 25, None)
    for _ in range(100):
        if worker.snapshot()['state'] == 'running':
            break
        time.sleep(.01)
    assert len(calls) == 3
    with pytest.raises(ValueError):
        worker.start('test0', 60, 25, None)
    with pytest.raises(ValueError):
        worker.stop('f'*32)
    worker.stop(worker.snapshot()['session'])
    worker._thread.join(4)
    assert worker.snapshot()['state'] == ('cleanup_error' if cleanup_error else 'stopped')
    assert all(child.poll() is not None for _, _, child in calls)
    if cleanup_error:
        with pytest.raises(ValueError):
            worker.start('test0', 60, 25, None)


def test_no_start_without_admission(inert, monkeypatch):
    worker, calls = inert
    for extra in [dict(interface='any'), dict(seconds=901), dict(packets=True),
                  dict(packets=50001), dict(raw=True), dict(seconds=60.0), dict(packets=0)]:
        body = dict(action='zeek_start', interface='test0', seconds=60, packets=12)
        with pytest.raises(ValueError):
            support_config.validate_action(body | extra)
    monkeypatch.setattr(session, '_readiness', lambda home: ('permission', None))
    with pytest.raises(ValueError):
        worker.start('test0', 900, 25, None)
    monkeypatch.setattr(execution_boundary, '_stage0_selected', True)
    with pytest.raises(execution_boundary.Stage0Denied):
        worker.start('test0', 900, 25, None)
    assert not calls


def test_hard_deadline_terminates_stubborn_helper(inert, tmp_path, monkeypatch):
    from types import SimpleNamespace

    worker, calls = inert
    (tmp_path/'helper.py').write_text('import time\ntime.sleep(60)')
    ticks = iter([0., 60., 62.])
    # Isolate the live deadline from the separate preflight budget.
    monkeypatch.setattr(worker, '_preflight', lambda decoder, options: None)
    monkeypatch.setattr(session, 'time', SimpleNamespace(time=time.time, monotonic=lambda: next(ticks, 62.)))
    sent = []
    signal_group = session._signal_group

    def ignore_interrupt(process, sig):
        sent.append(sig)
        if sig != session.signal.SIGINT:
            signal_group(process, sig)

    monkeypatch.setattr(session, '_signal_group', ignore_interrupt)
    worker.start('test0', 60, 2000, None)
    worker._thread.join(4)
    assert worker.snapshot()['state'] == 'failed'
    assert sent[0] == session.signal.SIGINT and session.signal.SIGKILL in sent
    assert len(calls) == 2 and all(child.poll() is not None for _, _, child in calls)


def test_bad_suffix_persists_nothing(inert, tmp_path):
    worker, _ = inert
    path = tmp_path/'decoder.py'
    path.write_text(path.read_text()+'print("untrusted")\n')
    saved = []

    class Evidence:
        enabled = True

        @staticmethod
        def append_records(category, rows):
            saved.extend(rows)
            return len(rows)

    worker.start('test0', 60, 10, Evidence())
    worker._thread.join(4)
    state = worker.snapshot()
    assert not saved and state['state'] == 'failed' and state['stored'] == 0
    assert 'untrusted' not in json.dumps(state)


@pytest.mark.parametrize('probe', [
    'raise SystemExit(1)',
    'print("unrecognized policy")',
    'print("x"*1025)',
    'import json\nprint(json.dumps(dict(kind="start",version="8.0.9")))',
    'import json\nprint(json.dumps(dict(kind="start",version="8.0.12")))',
])
def test_decoder_refusal_never_opens_capture(inert, tmp_path, probe):
    worker, calls = inert
    (tmp_path/'probe.py').write_text('import sys\nsys.stdin.buffer.read()\n'+probe)
    worker.start('test0', 60, 20, None)
    worker._thread.join(4)
    assert worker.snapshot()['state'] == 'failed'
    assert len(calls) == 1 and calls[0][0][0] == '/usr/bin/prlimit'
    assert calls[0][2].poll() is not None


def test_stop_during_decoder_probe_never_opens_capture(inert, tmp_path):
    worker, calls = inert
    (tmp_path/'probe.py').write_text('import time\ntime.sleep(60)')
    worker.start('test0', 60, 20, None)
    for _ in range(100):
        if calls:
            break
        time.sleep(.01)
    assert worker.snapshot()['state'] == 'starting'
    worker.stop(worker.snapshot()['session'])
    worker._thread.join(4)
    assert worker.snapshot()['state'] == 'stopped'
    assert len(calls) == 1 and calls[0][2].poll() is not None


def test_installer_version_is_supported_by_session_and_hud():
    from megalodon import dashboard_stories, dashboard_zeek, zeek_install, zeek_versions

    assert zeek_install.VERSION in zeek_versions.SESSION_VERSIONS
    schema = Path(__file__).resolve().parents[1]/'contracts/zeek-session/v1/metadata.schema.json'
    versions = json.loads(schema.read_text())['oneOf'][0]['properties']['version']['enum']
    assert set(versions) == set(zeek_versions.SESSION_VERSIONS)
    for producer in zeek_versions.SESSION_PRODUCERS:
        assert producer in dashboard_zeek.JS and producer in dashboard_stories.STORIES_JS


def test_decoder_version_change_rejects_session(inert, tmp_path):
    worker, _ = inert
    decoder = tmp_path/'decoder.py'
    decoder.write_text(decoder.read_text().replace('8.0.12', '8.0.10'))
    worker.start('test0', 60, 2000, None)
    worker._thread.join(4)
    assert worker.snapshot()['state'] == 'failed'
    assert worker.snapshot()['stored'] == 0
