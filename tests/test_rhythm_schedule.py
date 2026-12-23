"""The scheduled rhythm check: kept for `megalodon report`, and alerting only on findings the last run lacked."""
from __future__ import annotations

from contextlib import contextmanager
import json
import random
import time
from types import SimpleNamespace

import pytest

from megalodon import cli, results
from megalodon import rhythm_check as rc
from megalodon import schedule as sc
from megalodon import security_report as sr

HOST, C2, OTHER = '192.168.1.20', '45.33.32.156', '45.33.32.157'


def beacon(dst, seed, now):
    r, t, out = random.Random(seed), now - 2900, []
    for _ in range(30):
        out.append(rc.record(t, HOST, dst, 443, 'TCP', ('SYN',)))
        t += 120 * (1 - r.random() * 0.4)
    return out


@pytest.fixture
def store_run(tmp_path, monkeypatch):
    """Run `rhythm check` as the scheduler does, on starts that stand in for the audit store."""
    monkeypatch.setenv('HOME', str(tmp_path))
    sent = []
    starts = []

    @contextmanager
    def reader(_path):
        yield object()

    monkeypatch.setattr(cli, '_load', lambda _config: SimpleNamespace(
        db_path=tmp_path / 'audit.db', threat=SimpleNamespace(internal_networks=())))
    monkeypatch.setattr(cli, '_dashboard_reader', reader)
    monkeypatch.setattr(rc, 'read_store', lambda _reader, _hours, now=None: (list(starts), False))

    def alert(_args, findings, _title, _why):
        sent.append([(f['rule_id'], f['dst'], f['detail']) for f in findings])

    monkeypatch.setattr(cli, '_host_alert', alert)

    def run(*destinations, extra=()):
        now = time.time()
        starts[:] = [row for n, dst in enumerate(destinations) for row in beacon(dst, n, now)]
        with pytest.raises(SystemExit) as exit_:
            cli.entry(['rhythm', 'check', '--alert', *extra])
        return exit_.value.code

    return SimpleNamespace(run=run, sent=sent, home=tmp_path)


def test_the_scheduled_check_is_kept_and_alerts_each_finding_once(store_run, capsys):
    assert store_run.run(C2) == 1
    assert [[rule for rule, _, _ in batch] for batch in store_run.sent] == [['BEACON_COMB']]
    record = results.latest()['rhythm']
    assert record['exit_code'] == 1 and record['findings'] == 1
    capsys.readouterr()
    # The same beacon an hour later is listed again but not sent again; a new one is sent alone.
    assert store_run.run(C2) == 1
    assert len(store_run.sent) == 1
    assert store_run.run(C2, OTHER) == 1
    assert [[dst for _, dst, _ in batch] for batch in store_run.sent] == [[C2], [OTHER]]
    assert results.latest()['rhythm']['findings'] == 2


def test_a_run_whose_alert_failed_does_not_hide_its_findings_next_time(store_run, monkeypatch, capsys):
    monkeypatch.setattr(cli, '_host_alert', lambda *_a: cli._ALERTS_UNAVAILABLE)
    assert store_run.run(C2) == 2
    assert results.latest()['rhythm']['exit_code'] == 2
    sent = []
    monkeypatch.setattr(cli, '_host_alert', lambda _a, findings, *_r: sent.append(len(findings)))
    assert store_run.run(C2) == 1
    assert sent == [1]


def test_the_default_expected_list_is_read_when_present(store_run, capsys):
    folder = store_run.home / '.config' / 'megalodon'
    folder.mkdir(parents=True)
    (folder / 'expected-rhythms.txt').write_text(f'{C2}:443 update service\n')
    assert store_run.run(C2) == 0
    assert store_run.sent == []
    assert json.loads(capsys.readouterr().out)['rhythms'][0]['kind'] == 'expected'


def test_file_input_is_not_kept_and_alerts_everything(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv('HOME', str(tmp_path))
    sent = []
    monkeypatch.setattr(cli, '_host_alert', lambda _a, findings, *_r: sent.append(len(findings)))
    data = tmp_path / 'starts.jsonl'
    rows = beacon(C2, 1, time.time())
    data.write_text('\n'.join(json.dumps(dict(time=t, src=s, dst=d, port=p, flags='SYN')) for t, s, d, p, _ in rows))
    for _ in range(2):
        with pytest.raises(SystemExit) as exit_:
            cli.entry(['rhythm', 'check', '--input', str(data), '--alert'])
        assert exit_.value.code == 1
    assert sent == [1, 1]
    assert 'rhythm' not in results.latest()


def test_report_findings_name_where_and_what_they_mean(store_run, capsys):
    store_run.run(C2)
    finding = results.latest()['rhythm']['result']['findings'][0]
    assert finding['location'] == f'{HOST} -> {C2}:443' and finding['techniques'] == ['T1071']
    assert sr._where(finding) == finding['location']
    assert sr._meaning('rhythm', 'BEACON_COMB') == rc.RULES['BEACON_COMB']
    assert sr.CHECKS['rhythm']['group'] == 'Break-ins and backdoors'


def test_the_rhythm_check_runs_hourly_with_alerts():
    job = next(job for job in sc.JOBS if job.name == 'rhythm')
    assert job.command == ('rhythm', 'check', '--alert')
    assert (job.cron, job.interval) == ('53 * * * *', 3600)
