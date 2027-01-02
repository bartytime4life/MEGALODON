"""`megalodon report`: what is new since the owner last looked."""
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path

import pytest

from megalodon import results, schedule, security_report, since_looked

CASES = json.loads((Path(__file__).parent / 'fixtures/since_looked/cases.json').read_text())['cases']
START = datetime(2027, 1, 1, 8, tzinfo=timezone.utc)
TITLES = {name: info['title'] for name, info in security_report.CHECKS.items()}


def stamp(minutes):
    return (START + timedelta(minutes=minutes)).strftime('%Y-%m-%dT%H:%M:%SZ')


def keep(folder, made, minutes):
    found = made['findings']
    result = dict(findings=found, gaps=made['gaps'], **{k: made[k] for k in ('ways', 'keys') if k in made})
    if 'ports' in made:
        result['firewall'] = dict(ports=made['ports'])
    code = int(bool(found)) if made['exit'] is None else made['exit']
    results.keep(made['check'], result if code < 2 else None, code, folder=folder, now=stamp(minutes))


def played(folder, case):
    for number, made in enumerate(case['before']):
        keep(folder, made, number)
    if case.get('looked', True):
        since_looked.mark(since_looked.snapshot(START + timedelta(minutes=30), folder=folder), folder=folder)
    for finding in case.get('seen', ()):
        results.add_seen('listeners', finding, folder=folder, now=stamp(40))
    for number, made in enumerate(case['after']):
        keep(folder, made, 60 + number)
    checks = {made['check'] for made in [*case['before'], *case['after']]} or {'rootkit'}
    return since_looked.compare(results.latest(folder=folder), folder=folder, names=sorted(checks))


@pytest.mark.parametrize('case', CASES, ids=[c['name'] for c in CASES])
def test_made_up_runs(tmp_path, case):
    since, expect = played(tmp_path, case), case['expect']
    if expect.get('unmarked'):
        assert since['at'] is None and 'not marked' in str(since_looked.lines(since, TITLES))
        return
    for group, rows in since['groups'].items():
        assert [f'{r["check"]}:{r["rule"]}@{r["where"]}' for r in rows] == expect.get(group, []), group
    assert [f'{r["check"]}:{r["rule"]}@{r["where"]}' for rows in since['groups'].values() for r in rows if r.get('over')] == \
        expect.get('came_and_went', [])
    for name in ('not_checked', 'partly', 'never', 'quiet'):
        assert since[name] == expect.get(name, []), name
    assert since['not_followed'] == []
    said = str(since_looked.lines(since, TITLES))
    assert ' fixed' not in said.replace('does not say they were fixed', '')
    if not since['quiet']:
        assert 'Nothing new' not in said


def test_only_the_owner_moves_looked(tmp_path, monkeypatch):
    """No scheduled job passes the flag, and a report without it leaves the mark as it was."""
    assert not any('--looked' in part for job in schedule.JOBS for part in (*job.command, *(job.cron_command or ())))
    played(tmp_path, CASES[1])
    before = (tmp_path / 'looked.json').read_bytes()
    security_report.build(folder=tmp_path, system=False)
    assert (tmp_path / 'looked.json').read_bytes() == before


def test_a_run_that_was_not_followed_is_said(tmp_path, monkeypatch):
    case = next(c for c in CASES if c['name'] == 'a finding that came and went is still told')
    monkeypatch.setattr(since_looked, 'follow', lambda *a, **k: (_ for _ in ()).throw(OSError('disk full')))
    since = played(tmp_path, case)
    assert since['not_followed'] == ['rootkit'] and since['quiet'] == ['rootkit']
    assert 'Not every run was followed' in str(since_looked.lines(since, TITLES))


@pytest.mark.parametrize('spoil', ['text', 'mode', 'link'])
def test_a_mark_that_cannot_be_trusted_is_said(tmp_path, spoil):
    played(tmp_path, CASES[1])
    path = tmp_path / 'looked.json'
    if spoil == 'text':
        path.write_text('{}')
    elif spoil == 'mode':
        path.chmod(0o666)
    else:
        path.rename(tmp_path / 'other')
        path.symlink_to(tmp_path / 'other')
    since = since_looked.compare(results.latest(folder=tmp_path), folder=tmp_path)
    assert since['at'] is None and 'not known' in str(since_looked.lines(since, TITLES))
    assert results.keep('rootkit', dict(findings=[]), 0, folder=tmp_path).exists()


def test_the_mark_is_private(tmp_path):
    played(tmp_path, CASES[3])
    for path in tmp_path.glob('looked*.json'):
        assert path.stat().st_mode & 0o777 == 0o600
    assert len(list(tmp_path.glob('looked*.json'))) == 2


def test_no_more_than_so_many_are_kept(tmp_path, monkeypatch):
    monkeypatch.setattr(since_looked, 'MAX_NEW', 2)
    made = [dict(rule_id='R', subject=str(n), severity='LOW', detail='x') for n in range(5)]
    since = played(tmp_path, dict(before=[dict(check='rootkit', findings=[], gaps=[], exit=None)],
                                  after=[dict(check='rootkit', findings=made, gaps=[], exit=None),
                                         dict(check='rootkit', findings=[], gaps=[], exit=None)]))
    assert since['more'] == 3 and len(since['groups']['new']) == 2


def test_the_report_starts_with_it_and_the_flag_moves_the_mark_once_it_was_shown(tmp_path, monkeypatch, capsys):
    from megalodon import cli
    monkeypatch.setenv('HOME', str(tmp_path))
    monkeypatch.setattr(security_report, '_root_schedule', lambda system: None)
    folder = tmp_path / 'results'
    monkeypatch.setattr(results, 'DEFAULT_FOLDER', str(folder))
    made = dict(check='rootkit', findings=[], gaps=[], exit=None)
    hidden = dict(rule_id='HIDDEN_PROCESS', severity='HIGH', subject='<b>pid 7</b>', detail='made up')
    keep(folder, made, 0)

    def report(*words):
        with pytest.raises(SystemExit) as done:
            cli.main(['report', *words])
        return done.value.code, capsys.readouterr().out
    assert 'You have not marked a report' in report()[1] and not (folder / 'looked.json').exists()
    assert report('--looked')[0] == 0 and (folder / 'looked.json').exists()
    keep(folder, dict(made, findings=[hidden]), 5)
    said = report()[1]
    assert said.index('Since you last looked (') < said.index('What to do next')
    assert 'New findings: 1' in said and 'HIGH HIDDEN_PROCESS: <b>pid 7</b>' in said
    page = report('--format', 'html')[1]
    assert page.index('id="since"') < page.index('What to do next') and '<b>pid 7' not in page
    before = (folder / 'looked.json').read_bytes()
    monkeypatch.setattr(security_report, 'write', lambda *a: (_ for _ in ()).throw(OSError('disk full')))
    assert report('--looked', '--output', str(tmp_path / 'r.txt'))[0] == 2
    assert (folder / 'looked.json').read_bytes() == before, 'a report that was not shown was not looked at'
    assert report('--looked')[0] == 0
    assert 'New findings' not in report()[1]
    monkeypatch.setattr(security_report, '_root_schedule', lambda system: dict(jobs=['rootkit'], command='sudo megalodon report'))
    assert report('--looked')[0] == 2


def test_incidents_and_live_watches_are_told_too(tmp_path):
    case = next(c for c in CASES if c['name'] == 'nothing ran since')
    played(tmp_path, case)
    kept, later = results.latest(folder=tmp_path), START + timedelta(hours=5)

    def notes(now=later, hours=168, incidents=(), gap=None):
        since = security_report._since_looked(kept, tmp_path, now, hours, True, {'egress': 'active'}, incidents, gap, False)
        return since['title'] + ' ' + ' '.join(since['lines'][-1][1])
    incidents = [stamp(10), stamp(50)]
    assert '4 hours ago' in notes() and 'Programs connecting out' in notes()
    assert '1 incident had something new' in notes(incidents=incidents)
    assert 'new incidents is not known' in notes(gap='the ledger cannot be read')
    assert 'for the last 2 hours only' in notes(hours=2)
    assert 'dated after this report' in notes(now=START)


LISTENER = dict(rule_id='NEW_LISTENER', severity='MEDIUM', subject='tcp/8080 x', detail='made up', place='tcp/8080')


def watched(folder, before, after, *, run=True):
    """What is said when a live watch saw these findings before the mark and after it, and a whole check ran since."""
    made = dict(check='listeners', findings=[LISTENER], gaps=[], exit=None)
    keep(folder, made, 0)
    for number, finding in enumerate(before):
        results.add_seen('listeners', finding, folder=folder, now=stamp(number))
    since_looked.mark(since_looked.snapshot(START + timedelta(minutes=30), folder=folder), folder=folder)
    for number, finding in enumerate(after):
        results.add_seen('listeners', finding, folder=folder, now=stamp(40 + number))
    if run:
        keep(folder, made, 60)
    return since_looked.compare(results.latest(folder=folder), folder=folder, names=['listeners'])


def test_seeing_the_same_thing_again_is_not_a_change(tmp_path):
    sent = [dict(LISTENER, detected_at=stamp(n), live=True) for n in range(3)]
    assert watched(tmp_path / 'a', [], sent)['quiet'] == ['listeners']
    assert watched(tmp_path / 'b', sent[:1], sent[1:])['quiet'] == ['listeners']
    other = watched(tmp_path / 'c', [], [dict(LISTENER, detail='another program')])
    assert len(other['groups']['changed']) == 1


@pytest.mark.parametrize('spoil', ['unreadable', 'more than is listed', 'full'])
def test_a_watch_log_that_is_not_known_whole_shows_nothing_as_gone(tmp_path, monkeypatch, spoil):
    other = dict(LISTENER, subject='tcp/9 y', place='tcp/9')
    watched(tmp_path, [other], [], run=False)
    log = results.seen_path('listeners', tmp_path)
    if spoil == 'unreadable':
        log.chmod(0o666)
    else:
        if spoil == 'full':
            monkeypatch.setattr(results, 'MAX_SEEN_BYTES', log.stat().st_size)
            whole = results.seen('listeners', folder=tmp_path)
            monkeypatch.setattr(results, 'seen', lambda *a, **k: dict(whole, findings=[], times=[]))
        else:
            monkeypatch.setattr(results, 'MAX_FINDINGS', 1)
            results.add_seen('listeners', LISTENER, folder=tmp_path, now=stamp(41))
    keep(tmp_path, dict(check='listeners', findings=[LISTENER], gaps=[], exit=None), 60)
    since = since_looked.compare(results.latest(folder=tmp_path), folder=tmp_path, names=['listeners'])
    assert since['groups']['gone'] == [] and since['partly'] == ['listeners']


@pytest.mark.parametrize('marked_before', [False, True])
@pytest.mark.parametrize('again', [False, True])
def test_a_run_while_the_report_is_shown_is_not_lost(tmp_path, marked_before, again):
    clean = dict(check='rootkit', findings=[], gaps=[], exit=None)
    hidden = dict(clean, findings=[dict(rule_id='HIDDEN_PROCESS', severity='HIGH', subject='pid 7', detail='made up')])
    keep(tmp_path, clean, 0)
    if marked_before:
        since_looked.mark(since_looked.snapshot(START + timedelta(minutes=10), folder=tmp_path), folder=tmp_path)
    taken = since_looked.snapshot(START + timedelta(minutes=30), folder=tmp_path)
    keep(tmp_path, hidden, 31)
    if again:
        keep(tmp_path, clean, 32)
    since_looked.mark(taken, folder=tmp_path)
    keep(tmp_path, clean, 60)
    since = since_looked.compare(results.latest(folder=tmp_path), folder=tmp_path, names=['rootkit'])
    assert since['not_followed'] == ['rootkit'], 'more than one run may have ended before the mark was kept'
    assert [row['where'] for row in since['groups']['new']] == (
        [] if again and not marked_before else ['pid 7'])


def test_every_incident_is_counted_not_only_those_listed(tmp_path, monkeypatch):
    from megalodon import timeline
    played(tmp_path, next(c for c in CASES if c['name'] == 'nothing ran since'))
    kept, later = results.latest(folder=tmp_path), START + timedelta(hours=5)
    made = [dict(incident=f'I{n}', severity='HIGH' if n < 15 else 'LOW', first=stamp(1), last=stamp(10 if n < 15 else 50),
                 sources=[], rules=[], entities={}) for n in range(17)]
    monkeypatch.setattr(timeline, 'incidents', lambda **k: dict(incidents=made))
    lasts = []
    rows, gap = security_report._incidents(168, later, lasts=lasts)
    since = security_report._since_looked(kept, tmp_path, later, 168, True, {}, lasts, gap, False)
    assert len(rows) == 15
    assert '2 incidents had something new since' in str(since['lines']) and '2 of them are not listed' in str(since['lines'])


@pytest.mark.parametrize(('state', 'says'), [('active', 'Watched all the time'), ('failed', 'not running'),
                                             ('inactive', 'not running'), ('unknown', 'not running'),
                                             ('installed', 'whether it runs is not known')])
def test_a_watch_counts_only_while_it_runs(tmp_path, state, says):
    played(tmp_path, next(c for c in CASES if c['name'] == 'nothing ran since'))
    since = security_report._since_looked(results.latest(folder=tmp_path), tmp_path, START + timedelta(hours=5), 168, True,
                                          {'egress': state}, [], None, False)
    said = since['lines'][-1][1]
    assert any(says in line and 'Programs connecting out' in line for line in said)
    assert state == 'active' or 'Watched all the time' not in str(said)
