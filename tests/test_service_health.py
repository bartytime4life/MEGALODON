"""Synthetic tests for the read-only Linux systemd audit."""
from __future__ import annotations

import json
import sys
import time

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
