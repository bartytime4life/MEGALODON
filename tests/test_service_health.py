"""Synthetic tests for the read-only Linux systemd audit."""
from __future__ import annotations

import json
from pathlib import Path
import sys
import time

import pytest

from megalodon import schedule
from tools import service_health as health


def test_known_schedule_matches_audit_inventory():
    jobs = {job.name: job for job in schedule.JOBS}
    assert health.LIVE == {name for name, job in jobs.items() if job.calendar is None}
    assert health.INTERVAL == {name: job.interval for name, job in jobs.items() if job.calendar}
    for name, job in jobs.items():
        prefix = health.expected_command(name)
        assert prefix and job.command[:len(prefix)] == prefix


def test_timer_requires_recent_trigger_and_successful_service_exit():
    trigger = int(time.monotonic() * 1_000_000) - 10_000_000
    timer = {'LoadState': 'loaded', 'ActiveState': 'active'}
    clocks = [trigger, int(time.time() * 1_000_000) + 1_000_000, 0]
    service = {
        'ExecMainStartTimestampMonotonic': str(trigger + 5000),
        'ExecMainExitTimestampMonotonic': str(trigger + 10000),
        'ExecMainCode': '1', 'ExecMainStatus': '1', 'SuccessExitStatus': '1', 'Result': 'success',
    }
    assert health.timer_health(timer, service, clocks, 60).endswith('successful service exit 1')
    assert 'unverified' in health.timer_health(timer, service, clocks, 60, accepts_findings=False)
    assert 'unverified' in health.timer_health(timer, {**service, 'SuccessExitStatus': ''}, clocks, 60)
    assert 'unverified' in health.timer_health({}, service, clocks, 60)
    assert 'associated service start unverified' in health.timer_health(
        timer, {**service, 'ExecMainStartTimestampMonotonic': str(trigger - 2_000_000)}, clocks, 60,
    )


def test_process_activity_requires_the_current_invocation():
    running = {'ActiveState': 'active', 'SubState': 'running', 'MainPID': '44', 'InvocationID': 'current'}
    other = (1, 2, 'application finding', 'old', None)
    current = (2, 3, 'application finding', 'current', None)
    assert 'coverage unverified' in health.service_health(running, [other], False, True, 3)[0]
    assert 'produced findings' in health.service_health(running, [current], False, True, 3)[0]
    assert 'RESTART INSTABILITY' in health.service_health(running, [current], True, True, 3)[0]
    assert 'current process state unverified' in health.service_health({}, [current], False, True, 3)[0]


def test_journal_keeps_only_fixed_categories_for_attributed_records(monkeypatch):
    unit = 'megalodon-hud.service'
    uid = str(health.UID)
    fixture = [
        {'USER_UNIT': unit, '_UID': uid, '_COMM': 'systemd', 'MESSAGE_ID': health.RESTART,
         '__REALTIME_TIMESTAMP': '100', 'MESSAGE': 'internal journal detail'},
        {'USER_UNIT': unit, '_UID': uid, '_COMM': 'python', 'MESSAGE_ID': health.RESTART,
         '__REALTIME_TIMESTAMP': '200'},
        {'_SYSTEMD_USER_UNIT': unit, '_UID': uid, '__REALTIME_TIMESTAMP': '300',
         'MESSAGE': 'alerts unavailable: https://example.invalid/private-token'},
        {'_SYSTEMD_USER_UNIT': unit, '_UID': '99999', '__REALTIME_TIMESTAMP': '400',
         'MESSAGE': 'alerts unavailable: other account'},
    ]
    monkeypatch.setattr(health, 'command', lambda _argv, timeout: (
        0, '\n'.join(json.dumps(row) for row in fixture),
    ))
    records, status = health.journal('user', unit, 1)
    assert status == 'bounded journal evidence'
    assert [(row[0], row[2]) for row in records] == [(100, 'restart'), (300, 'alert setup error')]
    assert 'private-token' not in repr(records)


@pytest.mark.parametrize('scope', ('user', 'system'))
@pytest.mark.parametrize('failed_output', (False, True))
@pytest.mark.parametrize(('recent_rc', 'lifecycle_rc', 'has_records', 'expected_status'), (
    (0, 0, True, 'bounded journal evidence'),
    (125, 0, True, 'partial journal evidence; recent-record query unavailable'),
    (0, 1, True, 'partial journal evidence; lifecycle query unavailable'),
    (1, 1, True,
     'journal evidence unavailable; recent-record and lifecycle queries unavailable'),
    (0, 0, False, 'no classified records visible'),
    (125, 0, False, 'partial journal evidence; recent-record query unavailable'),
    (0, 1, False, 'partial journal evidence; lifecycle query unavailable'),
))
def test_journal_preserves_successful_query_evidence_and_reports_gaps(
        monkeypatch, scope, recent_rc, lifecycle_rc, has_records, expected_status, failed_output):
    monkeypatch.setattr(health, 'UID', 1000)
    unit = 'megalodon-hud.service'
    app_field, manager_field = (('_SYSTEMD_USER_UNIT', 'USER_UNIT') if scope == 'user'
                                else ('_SYSTEMD_UNIT', 'UNIT'))
    fixtures = (
        {app_field: unit, '_UID': str(health.UID), '__REALTIME_TIMESTAMP': '100',
         'MESSAGE': 'alerts unavailable: https://example.invalid/private-token'},
        {manager_field: unit, '_UID': str(health.UID), '_PID': '1', '_COMM': 'systemd',
         '__REALTIME_TIMESTAMP': '200', 'MESSAGE_ID': health.RESTART,
         'MESSAGE': 'private manager details'},
    )
    outcomes = iter(zip((recent_rc, lifecycle_rc), fixtures, strict=True))
    calls = []

    def collect(argv, timeout):
        calls.append((argv, timeout))
        rc, fixture = next(outcomes)
        # Failed commands can leave valid-looking partial output. It must not
        # become evidence, even when the other query succeeds with no records.
        return rc, json.dumps(fixture) if (failed_output if rc else has_records) else ''

    monkeypatch.setattr(health, 'command', collect)
    records, status = health.journal(scope, unit, 36)
    expected = []
    if has_records and not recent_rc:
        expected.append((100, 0, 'alert setup error', '', None))
    if has_records and not lifecycle_rc:
        expected.append((200, 0, 'restart', '', None))
    assert records == expected
    assert status == expected_status
    assert 'private' not in repr(records)
    assert len(calls) == 2
    for argv, timeout in calls:
        assert argv[:11] == [
            '/usr/bin/journalctl', '--no-pager', '-q', '-b', '--since=-36h', '-n', '80',
            '-o', 'json', '--output-fields=' + health.JOURNAL_FIELDS,
            '--user-unit' if scope == 'user' else '--unit',
        ]
        assert argv[11] == unit
        assert timeout == 7
    assert calls[0][0][12:] == []
    assert calls[1][0][12:] == ['MESSAGE_ID=' + mid for mid in (
        health.STARTED, health.STARTING, health.STOPPED, health.FAILED,
        health.RESTART, health.MAIN_EXIT,
    )]


@pytest.mark.parametrize('extension', ('service', 'timer'))
def test_report_shows_partial_journal_status_with_surviving_events(
        monkeypatch, capsys, extension):
    unit = 'megalodon-listeners.' + extension
    status = 'partial journal evidence; recent-record query unavailable'
    snapshots = {'user': ({unit: []}, set(), [unit], False, False, None)}
    events = [(100, 0, 'restart', '', None)]
    source = Path('/synthetic/source')

    def no_command(*_args, **_kwargs):
        raise AssertionError('report attempted to inspect the host')

    monkeypatch.setattr(sys, 'argv', ['service_health.py', '--scope', 'user', '--sample-seconds', '0'])
    monkeypatch.setattr(health, 'UID', 1000)
    monkeypatch.setattr(health.time, 'time', lambda: 1_700_000_000)
    monkeypatch.setattr(health, 'command', no_command)
    monkeypatch.setattr(health, 'inspect_scopes', lambda *_args: (
        snapshots, {'user': {}}, {'user': {}}, {('user', unit): (events, status)}, {},
    ))
    monkeypatch.setattr(health, 'read_regular', lambda *_args: (None, 'missing'))
    monkeypatch.setattr(health, 'present', lambda path: (
        'present' if path == source / 'megalodon/__main__.py' else 'missing'
    ))
    monkeypatch.setattr(health, 'directories', lambda _scope: ())
    monkeypatch.setattr(health, 'disk_unit', lambda *_args: ({
        ('Service', 'ExecStart'): [
            '/usr/bin/env PYTHONPATH=/synthetic/source /usr/bin/python3 -m megalodon listeners watch',
        ],
    }, False, True))
    monkeypatch.setattr(health, 'account', lambda *_args: None)
    monkeypatch.setattr(health.os, 'access', lambda *_args: True)
    monkeypatch.setattr(health, 'checkout', lambda _source: 'synthetic checkout identity')
    monkeypatch.setattr(health, 'scope_config', lambda *_args: (
        'synthetic settings', 'none configured', 'live blocking not selected', 'off in parsed policy',
    ))

    assert health.main() == 0
    output = capsys.readouterr().out
    assert f'Journal: {status}.' in output
    if extension == 'service':
        assert 'Journal last classified event 1970-01-01 00:00:00Z (restart)' in output
        assert 'Last journal restart: 1970-01-01 00:00:00Z' in output
        assert 'journal restart samples 1' in output


def test_webhook_preflight_checks_metadata_only(tmp_path, monkeypatch):
    secret = tmp_path / 'private-alert-reference'
    secret.write_text('https://example.invalid/private-token', encoding='utf-8')
    secret.chmod(0o600)
    context = health.Context('operator', tmp_path.stat().st_uid, tmp_path)
    alerts = {'alerts': {'enabled': True, 'destination': [
        {'name': 'private-destination-name', 'kind': 'webhook', 'url_file': str(secret)},
    ]}}

    def no_open(*_args, **_kwargs):
        raise AssertionError('secret file opened')

    monkeypatch.setattr(health, 'read_regular', no_open)
    note, egress = health.alert_preflight(alerts, context, tmp_path, True)
    assert egress == 'configured'
    assert 'contents unchecked' in note
    assert 'private-' not in note
    secret.chmod(0o644)
    assert 'metadata missing, refused, or inaccessible' in health.alert_preflight(
        alerts, context, tmp_path, True,
    )[0]


def test_launchers_and_drop_ins_are_inspected_without_execution(tmp_path):
    argv = ['/usr/bin/env', 'PYTHONPATH=/tmp/source', '/usr/bin/python3', '-m', 'megalodon', 'hud']
    assert health.launcher(argv) == ('/usr/bin/python3', '/tmp/source', ['hud'], True)
    argv.insert(3, '-I')
    assert health.launcher(argv) == ('/usr/bin/python3', '', ['hud'], True)
    unit = tmp_path / 'megalodon-listeners.service'
    unit.write_text('[Service]\nExecStart=/usr/bin/false\n', encoding='utf-8')
    drop_in = tmp_path / 'megalodon-.service.d'
    drop_in.mkdir()
    (drop_in / 'override.conf').touch()
    assert health.disk_unit(unit, unit.name, (tmp_path,))[1]


def test_host_response_risk_is_visible_with_disabled_enforcement():
    config = ('TOML parsed', 'none configured', 'live blocking not selected', 'off in parsed policy')
    assert 'external transmission command' in health.plan_risk(
        'heartbeat', ['heartbeat', 'send'], config, True, 'user',
    )
    assert 'host response/recovery command (off in parsed policy)' in health.plan_risk(
        'devices', ['devices', 'watch', '--respond'], config, True, 'user',
    )
    assert 'custom command requires review' in health.plan_risk(
        'listeners', ['listeners', 'baseline'], config, True, 'user',
    )


def test_ransomware_watch_classifies_implicit_external_alerts():
    args = list(next(job.command for job in schedule.JOBS if job.name == 'ransomware'))
    configured = ('TOML parsed', 'configured', 'live blocking not selected', 'off in parsed policy')
    for job_name in ('ransomware', 'renamed-watch'):
        assert 'external alert transport configured' in health.plan_risk(
            job_name, args, configured, True, 'system',
        )
    assert 'external alert transport configured' in health.plan_risk(
        'devices', ['devices', 'watch', '--alert'], configured, True, 'system',
    )
    assert 'external alert transport configured' not in health.plan_risk(
        'ransomware', ['ransomware', 'init'], configured, True, 'system',
    )


def test_ransomware_optional_settings_distinguish_absent_and_unreadable(tmp_path, monkeypatch):
    context = health.Context('operator', health.UID, tmp_path)
    watch = ['ransomware', 'watch', '--respond']
    mode = health.alert_settings_mode('ransomware', watch)
    absent = health.scope_config(context, watch, tmp_path, True, mode, False)
    assert absent[:2] == ('optional alert settings absent', 'none configured')
    assert not any('egress settings unresolved' in risk for risk in health.plan_risk(
        'ransomware', watch, absent, True, 'user',
    ))
    other_account = health.Context('service', health.UID + 1, tmp_path)
    assert health.scope_config(other_account, watch, tmp_path, True, mode, False)[1] == 'unknown'

    explicit = [*watch, '--config', str(tmp_path / 'explicit-settings.toml')]
    mode = health.alert_settings_mode('ransomware', explicit)
    assert health.scope_config(context, explicit, tmp_path, True, mode, False)[:2] == ('missing', 'unknown')

    monkeypatch.setattr(health, 'config', lambda _path: (None, 'permission unavailable'))
    mode = health.alert_settings_mode('ransomware', watch)
    refused = health.scope_config(context, watch, tmp_path, True, mode, False)
    assert refused[:2] == ('permission unavailable', 'unknown')
    assert 'egress settings unresolved' in health.plan_risk('ransomware', watch, refused, True, 'user')


def test_service_report_shows_implicit_external_alerts(tmp_path, monkeypatch, capsys):
    unit = 'megalodon-ransomware.service'
    argv = ['/usr/bin/megalodon', 'ransomware', 'watch', '--respond']
    context = health.Context('operator', 1000, tmp_path)
    snapshots = {'user': ({unit: []}, {unit}, [unit], False, False, None)}
    logs = {('user', unit): ([], 'no records')}
    settings = b'[alerts]\nenabled = true\n[[alerts.destination]]\nname = "review"\nkind = "syslog"\nhost = "hidden.example.invalid"\n'

    def fixture_read(path, *_args):
        if path == tmp_path / '.config/megalodon/settings.toml':
            return settings, 'readable'
        return None, 'missing'

    def unexpected_command(*_args, **_kwargs):
        raise AssertionError('the diagnostic fixture launched a command')

    monkeypatch.setattr(sys, 'argv', ['service_health', '--scope', 'user', '--sample-seconds', '0'])
    monkeypatch.setattr(health, 'UID', context.uid)
    monkeypatch.setattr(health, 'ACCOUNTS', {str(context.uid): context})
    monkeypatch.setattr(health, 'read_regular', fixture_read)
    monkeypatch.setattr(health, 'present', lambda _path: 'missing')
    monkeypatch.setattr(health, 'package', lambda _path: 'fixture package')
    monkeypatch.setattr(health, 'inspect_scopes', lambda *_args: (snapshots, {'user': {}}, {}, logs, {}))
    monkeypatch.setattr(health, 'disk_unit', lambda *_args: ({('Service', 'ExecStart'): [' '.join(argv)]}, False, True))
    monkeypatch.setattr(health, 'command', unexpected_command)

    assert health.main() == 0
    output = capsys.readouterr().out
    assert 'Settings: TOML parsed' in output
    assert 'external alert transport configured' in output
    assert 'hidden.example.invalid' not in output


def test_subprocess_output_and_time_are_bounded(monkeypatch):
    monkeypatch.setattr(health, 'MAX_COMMAND_BYTES', 1024)
    assert health.command([sys.executable, '-I', '-c', 'print(1234)']) == (0, '1234\n')
    assert health.command([sys.executable, '-I', '-c', 'print("x" * 2048)']) == (125, '')
    assert health.command([sys.executable, '-I', '-c', 'import time; time.sleep(15)'], timeout=0.1) == (125, '')


def _shadow_rows(lines, invocation='a' * 32, stream='b' * 32, start=1):
    return [
        {
            '_SYSTEMD_USER_UNIT': health.SHADOW_SERVICE, '_UID': str(health.UID),
            '_SYSTEMD_INVOCATION_ID': invocation, '_STREAM_ID': stream,
            '__REALTIME_TIMESTAMP': str(i), '__MONOTONIC_TIMESTAMP': str(i),
            'MESSAGE': message,
        }
        for i, message in enumerate(lines, start)
    ]


def _shadow_journal(monkeypatch, rows):
    def command(argv, timeout):
        if any(item.startswith('MESSAGE_ID=') for item in argv):
            return 0, ''
        assert argv[argv.index('-n') + 1] == str(health.SHADOW_RECORDS)
        return 0, '\n'.join(json.dumps(row) for row in rows)

    monkeypatch.setattr(health, 'command', command)
    return health.journal('user', health.SHADOW_SERVICE, 1)[0]


@pytest.mark.parametrize(('recent_rc', 'lifecycle_rc'), ((0, 1), (125, 0)))
def test_shadow_journal_reconstruction_respects_independent_query_outcomes(
        monkeypatch, recent_rc, lifecycle_rc):
    monkeypatch.setattr(health, 'UID', 1000)
    report = {'schema': 'megalodon-response-run-v1', 'mode': 'shadow',
              'gaps': ['network: synthetic private marker']}
    lines = json.dumps(report, indent=2).splitlines()
    rows = _shadow_rows(lines)
    calls = []

    def command(argv, timeout):
        lifecycle = any(item.startswith('MESSAGE_ID=') for item in argv)
        calls.append(lifecycle)
        assert argv[argv.index('-n') + 1] == str(
            health.JOURNAL_RECORDS if lifecycle else health.SHADOW_RECORDS,
        )
        assert timeout == 7
        return (lifecycle_rc, '') if lifecycle else (
            recent_rc, '\n'.join(json.dumps(row) for row in rows),
        )

    monkeypatch.setattr(health, 'command', command)
    records, status = health.journal('user', health.SHADOW_SERVICE, 1)
    assert calls == [False, True]
    if recent_rc:
        assert records == []
        assert status == 'partial journal evidence; recent-record query unavailable'
    else:
        # The multiline report is classified only after both queries finish.
        assert records == [(len(lines), len(lines), health.SHADOW_GAPS, 'a' * 32, None)]
        assert status == 'partial journal evidence; lifecycle query unavailable'
    assert 'private marker' not in repr(records)


def test_shadow_journal_classifies_actual_scheduled_cli_output(monkeypatch, capsys):
    from argparse import Namespace
    from megalodon import cli, response_engine

    monkeypatch.setattr(response_engine, 'run', lambda **_paths: {
        'schema': response_engine.REPORT_SCHEMA, 'mode': 'shadow',
        'gaps': ['network: private marker [invalid] "quoted" \\ newline\n details'],
        'latest': [{'actions': ['collect evidence'], 'status': 'evaluated'}],
    })
    args = Namespace(respond_command='run', policy=None, ledger=None, state=None)
    assert cli._respond(args) == 0
    lines = capsys.readouterr().out.splitlines()
    assert lines[0] == '{' and len(lines) > 1
    # journald may trim the line indentation.
    rows = _shadow_rows([line.lstrip() for line in lines])
    events = _shadow_journal(monkeypatch, rows)
    assert events == [(len(lines), len(lines), health.SHADOW_GAPS, 'a' * 32, None)]
    assert 'private marker' not in repr(events)


def test_shadow_journal_reports_compact_and_complete_clear_evidence(monkeypatch):
    report = {'schema': 'megalodon-response-run-v1', 'mode': 'shadow', 'gaps': []}
    compact = _shadow_rows([json.dumps(report)])
    del compact[0]['_STREAM_ID']
    indented = _shadow_rows(json.dumps(report, indent=2).splitlines(), stream='c' * 32, start=4)
    events = _shadow_journal(monkeypatch, compact + indented)
    assert [event[2] for event in events] == [health.SHADOW_CLEAR, health.SHADOW_CLEAR]


def test_shadow_journal_does_not_join_across_invocations_streams_or_missing_lines(monkeypatch):
    report = {'schema': 'megalodon-response-run-v1', 'mode': 'shadow', 'gaps': []}
    lines = json.dumps(report, indent=2).splitlines()
    for field, value in (('_SYSTEMD_INVOCATION_ID', 'c' * 32), ('_STREAM_ID', 'd' * 32)):
        rows = _shadow_rows(lines)
        rows[-1][field] = value
        assert _shadow_journal(monkeypatch, rows) == []
    rows = _shadow_rows(lines)
    rows[1]['_LINE_BREAK'] = 'line-max'
    assert _shadow_journal(monkeypatch, rows) == []
    assert _shadow_journal(monkeypatch, _shadow_rows(lines[1:])) == []
    assert _shadow_journal(monkeypatch, _shadow_rows(lines[:-1])) == []
    monkeypatch.setattr(health, 'SHADOW_REPORT_LIMIT', 10)
    assert _shadow_journal(monkeypatch, _shadow_rows(lines)) == []


def test_root_units_as_schedule_writes_them_are_known_commands():
    """`schedule` gives root's units `python3 -s -P -m megalodon`: each is read as MEGALODON's own, with its
    PYTHONPATH, not as a custom command."""
    import shlex
    launcher = ['/usr/bin/env', 'PYTHONPATH=/opt/megalodon', '/usr/bin/python3', *schedule.ROOT_FLAGS, '-m', 'megalodon']
    for job in schedule.JOBS:
        if not job.root_only and job.name not in {'containers', 'ebpf'}:
            continue
        service = next(text for name, text in schedule.units(job, launcher, True).items() if name.endswith('.service'))
        start = next(line for line in service.splitlines() if line.startswith('ExecStart='))
        exe, search, args, known = health.launcher(shlex.split(start.removeprefix('ExecStart=')))
        assert (exe, search, known) == ('/usr/bin/python3', '/opt/megalodon', True), job.name
        expected = health.expected_command(job.name)
        assert expected and tuple(args[:len(expected)]) == expected, job.name


def test_a_checkout_root_owns_is_read_by_another_account(tmp_path, monkeypatch):
    """Git refuses a repository another account owns; root's own copy, as root's units now run from, is let through,
    and only that one."""
    import os
    from pathlib import Path
    calls = []
    monkeypatch.setattr(health, 'command', lambda argv, timeout=5: calls.append(argv) or (1, ''))
    health.git(tmp_path, 'rev-parse', 'HEAD')
    assert not any(arg.startswith('safe.directory=') for arg in calls[-1]), 'not a root-owned Git checkout'
    root = Path('/tmp/megalodon-root-trust-test')
    layout = {
        '/': (0o40755, 0), '/tmp': (0o41777, 0), str(root): (0o40755, 0),
        str(root / '.git'): (0o40755, 0), str(root / '.git/config'): (0o100644, 0),
    }
    real = os.lstat

    def info(path, *args, **kwargs):
        name = str(path)
        if name in layout:
            mode, uid = layout[name]
            return os.stat_result((mode, 0, 0, 0, uid, 0, 0, 0, 0, 0))
        if name.startswith(str(root)):
            raise FileNotFoundError(name)
        return real(path, *args, **kwargs)

    monkeypatch.setattr(health.os, 'lstat', info)
    monkeypatch.setattr(health.os, 'getuid', lambda: 1000)
    health.git(root, 'rev-parse', 'HEAD')
    assert calls[-1][:5] == ['/usr/bin/git', '--no-optional-locks', '-c', f'safe.directory={root}', '-C']
    unsafe = (
        (root, (0o40755, 1001)), (root, (0o40777, 0)), (root, (0o120777, 0)),
        (root / '.git', (0o40755, 1001)), (root / '.git', (0o40775, 0)),
        (root / '.git', (0o120777, 0)), (root / '.git', (0o100644, 0)),
        (root / '.git/config', (0o100644, 1001)), (root / '.git/config', (0o100664, 0)),
        (root / '.git/config', (0o120777, 0)), (root / '.git/config', None),
        (root / '.git/config.worktree', (0o100644, 1001)),
        (root / '.git/commondir', (0o100644, 0)), (root / '.git/gitdir', (0o120777, 0)),
        (Path('/tmp'), (0o40777, 0)), (Path('/tmp'), (0o41777, 1001)),
    )
    for path, replacement in unsafe:
        original = layout.get(str(path))
        if replacement is None:
            layout.pop(str(path), None)
        else:
            layout[str(path)] = replacement
        health.git(root, 'rev-parse', 'HEAD')
        assert not any(arg.startswith('safe.directory=') for arg in calls[-1]), (path, replacement)
        if original is None:
            layout.pop(str(path), None)
        else:
            layout[str(path)] = original
    monkeypatch.setattr(health.os, 'getuid', lambda: 0)
    health.git(root, 'rev-parse', 'HEAD')
    assert not any(arg.startswith('safe.directory=') for arg in calls[-1]), 'root keeps Git\'s native check'


def test_a_checkout_root_owns_has_its_commit_named_live():
    """As root's units on a desktop: a checkout root cloned, read by the desktop user."""
    import os
    from pathlib import Path
    import shutil
    import tempfile
    import subprocess
    import pytest
    if os.getuid() != 0 or not shutil.which('setpriv') or not os.path.exists('/usr/bin/git'):
        pytest.skip('needs root, setpriv and git to read root\'s checkout as another account')
    # This Python may not start as that account (one under /root, such as pyenv's): then the test cannot run.
    probe = subprocess.run(['setpriv', '--reuid=65534', '--regid=65534', '--clear-groups', sys.executable, '-I', '-c',
                            'pass'], capture_output=True, timeout=60, env={'HOME': '/tmp', 'PATH': '/usr/bin:/bin'})
    if probe.returncode != 0:
        pytest.skip(f'{sys.executable} does not start as another account')
    tmp_path = Path(tempfile.mkdtemp(prefix='megalodon-root-checkout-'))     # one the other account may enter
    try:
        _read_roots_checkout_as_another_account(tmp_path)
    finally:
        shutil.rmtree(tmp_path)


def test_root_checkout_trust_does_not_cover_another_accounts_git_directory(tmp_path, monkeypatch):
    """A root-owned worktree can still contain Git metadata another account controls."""
    import os
    calls = []
    metadata = tmp_path / '.git'
    metadata.mkdir()
    (metadata / 'config').write_text('[core]\nrepositoryformatversion = 0\n')
    real = os.lstat
    protected = {str(tmp_path), *(str(path) for path in tmp_path.parents), str(metadata / 'config')}

    def info(path, *args, **kwargs):
        observed = real(path, *args, **kwargs)
        fields = list(observed)
        # Model the root-owned wrapper and metadata another account controls without changing owners.
        if str(path) in protected:
            fields[4] = 0
        elif str(path) == str(metadata):
            fields[4] = 1001
        return os.stat_result(fields)

    monkeypatch.setattr(health.os, 'lstat', info)
    monkeypatch.setattr(health.os, 'getuid', lambda: 1000)
    monkeypatch.setattr(health, 'command', lambda argv, timeout=5: calls.append(argv) or (1, ''))
    health.git(tmp_path, 'rev-parse', 'HEAD')
    assert not any(arg.startswith('safe.directory=') for arg in calls[-1])


def _read_roots_checkout_as_another_account(tmp_path):
    import shutil
    import subprocess
    tmp_path.chmod(0o755)
    repo = tmp_path / 'megalodon'
    (repo / 'megalodon').mkdir(parents=True)
    (repo / 'megalodon' / '__init__.py').write_text('')
    (repo / 'pyproject.toml').write_text('')
    git = ['git', '-c', 'user.email=root@localhost', '-c', 'user.name=root', '-C', str(repo)]
    for args in (['init', '-q'], ['add', '-A'], ['commit', '-qm', 'placeholder']):
        subprocess.run([*git, *args], check=True, capture_output=True)
    subprocess.run(['chmod', '-R', 'a+rX', str(tmp_path)], check=True)
    tool = tmp_path / 'tool'
    tool.mkdir()
    shutil.copy(health.__file__, tool / 'service_health.py')
    tool.chmod(0o755)
    code = f"import sys; sys.path.insert(0, {str(tool)!r}); import service_health as h; from pathlib import Path; " \
           f"print(h.checkout(Path({str(repo)!r})))"
    result = subprocess.run(['setpriv', '--reuid=65534', '--regid=65534', '--clear-groups', sys.executable, '-I', '-c',
                             code], capture_output=True, text=True, timeout=60, env={'HOME': '/tmp', 'PATH': '/usr/bin:/bin'})
    assert result.returncode == 0, result.stderr
    assert result.stdout.startswith('checkout ') and 'commit unknown' not in result.stdout, result.stdout


def test_the_notice_of_assistant_requests_is_reviewed_as_an_alert_sender():
    command = ['guardian', 'notify']
    assert health.alert_settings_mode('guardian-notify', command) == 'required'
    risks = health.plan_risk('guardian-notify', command, ('parsed', 'configured', 'unknown', 'unknown'), True, 'user')
    assert risks == ['external alert transport configured']
    assert health.alert_settings_mode('guardian', ['guardian', 'status']) is None
