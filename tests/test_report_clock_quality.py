"""Clock labels in `megalodon report` (#1421): findings recorded around a step, while unsynchronized, or in a period no
clock check covered say so, and their recorded times are kept. Synthetic clock readings; no real clock is read or set."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json

import pytest

from megalodon import clock_quality as cq
from megalodon import guided_review, results
from megalodon import security_report as sr
from megalodon import timeline as tl

NOW = datetime(2026, 11, 26, 8, 0, tzinfo=timezone.utc)
T0 = (NOW - timedelta(hours=1)).timestamp()
BOOT = '11111111-2222-3333-4444-555555555555'
FINDING = dict(rule_id='SETTING_WEAKENED', severity='HIGH', path='/etc/ssh/sshd_config')


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv('HOME', str(tmp_path / 'home'))
    (tmp_path / 'home/.config/megalodon').mkdir(parents=True)
    return tmp_path / 'home'


def reading(boottime, realtime, state='synchronized'):
    cq.check(reading=(BOOT, boottime, realtime), sync=(dict(state=state), []))


def stepped_then_clean():
    """T0 .. T0+600 synchronized, T0+600 .. T0+1230 holding a 30 s step, then synchronized again to T0+1830."""
    reading(1000.0, T0)
    reading(1600.0, T0 + 600)
    reading(2200.0, T0 + 1230)
    reading(2800.0, T0 + 1830)


def at(seconds):
    return datetime.fromtimestamp(T0 + seconds, timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def keep(check, findings, seconds, **extra):
    results.keep(check, dict(findings=findings, **extra), 1 if findings else 0, now=at(seconds))


def build():
    return sr.build(now=NOW, system=False)


def finding(report, check, index=0):
    return next(c for c in report['checks'] if c['check'] == check)['findings'][index]


@pytest.mark.parametrize('seconds, quality', [(300, 'synchronized'), (900, 'stepped'), (1500, 'synchronized'),
                                              (3000, 'unknown'), (-9999, 'unknown')])
def test_a_finding_carries_the_clock_quality_of_when_it_was_recorded(home, seconds, quality):
    stepped_then_clean()                    # the clock is synchronized again by the time the report is made
    keep('hardening', [FINDING], seconds)
    report = build()
    one = finding(report, 'hardening')
    assert (one['clock_quality'], one['recorded_at']) == (quality, at(seconds)), 'the recorded time is kept as it was'
    assert report['clock_quality'] == {quality: 1} and report['counts']['HIGH'] == 1 and report['verdict'] == 'act'
    heading = guided_review.items(report)[0]['heading']
    for shown in (sr.text(report), sr.page(report), heading):
        assert (f'recorded {at(seconds)}  [clock {quality}]' in shown) == (quality != 'synchronized')
    for shown in (sr.text(report), sr.page(report)):
        assert (f'1 finding recorded at an uncertain time, marked below (1 clock {quality})' in shown) \
            == (quality != 'synchronized')


def test_a_finding_from_an_unsynchronized_period_is_marked(home):
    reading(1000.0, T0, 'unsynchronized')
    reading(1600.0, T0 + 600, 'unsynchronized')
    keep('hardening', [FINDING], 300)
    assert 'SETTING_WEAKENED — /etc/ssh/sshd_config  recorded ' + at(300) + '  [clock unsynchronized]' in sr.text(build())


def test_without_a_clock_log_nothing_is_labelled_and_the_report_says_so(home):
    keep('hardening', [FINDING], 300)
    report = build()
    assert 'clock_quality' not in finding(report, 'hardening')
    assert report['clock_quality'].startswith('not recorded')
    assert '[clock' not in sr.text(report) and 'Clock quality not recorded' in sr.text(report)
    assert 'Clock quality not recorded' in sr.page(report)
    # A log others could write is not trusted to vouch for a time.
    stepped_then_clean()
    (home / '.local/state/megalodon/clock-quality.jsonl').chmod(0o644)
    assert build()['clock_quality'].startswith('not recorded')


def test_an_unreadable_recorded_time_is_unknown_never_synchronized(home):
    stepped_then_clean()
    results.keep('hardening', dict(findings=[FINDING]), 1, now='yesterday')
    assert finding(build(), 'hardening')['clock_quality'] == 'unknown'


def test_a_carried_finding_is_labelled_by_when_it_was_last_seen(home):
    stepped_then_clean()
    keep('hardening', [FINDING], 900)
    keep('hardening', [], 1500, gaps=['/etc could not be read'])      # a later, incomplete run in a good period
    one = finding(build(), 'hardening')
    assert (one['clock_quality'], one['recorded_at']) == ('stepped', at(900))


def test_a_watch_finding_is_labelled_by_when_the_watch_saw_it(home):
    stepped_then_clean()
    port = dict(rule_id='NEW_LISTENER', severity='HIGH', listener='tcp:4444')
    results.add_seen('listeners', port, now=at(1500))
    results.add_seen('listeners', dict(port, detected_at='x'), now=at(900))
    results.add_seen('listeners', dict(port, listener='tcp:5555'), now=at(1500))
    report = build()
    by_place = {f['where']: f for f in next(c for c in report['checks'] if c['check'] == 'listeners')['findings']}
    assert by_place['tcp:4444']['repeats'] == 2, 'grouped, and still showing the uncertain sighting'
    assert (by_place['tcp:4444']['clock_quality'], by_place['tcp:4444']['recorded_at']) == ('stepped', at(900))
    assert by_place['tcp:5555']['clock_quality'] == 'synchronized'
    assert report['clock_quality'] == dict(stepped=1, synchronized=2), 'each sighting is counted'
    # Seen by the watch in the stepped period and by the check in a good one: once, still marked.
    keep('listeners', [port], 1500)
    assert finding(build(), 'listeners')['clock_quality'] == 'stepped'


def test_a_clean_result_shows_the_clock_quality_of_its_last_run(home):
    stepped_then_clean()
    keep('hardening', [], 900)
    report = build()
    assert next(c for c in report['checks'] if c['check'] == 'hardening')['clock_quality'] == 'stepped'
    assert f'Last run {at(900)} UTC  [clock stepped]' in sr.page(report)


def test_a_whole_second_shared_with_a_step_is_not_called_synchronized():
    log = [dict(quality='synchronized', **{'from': T0, 'to': T0 + 600.4}),
           dict(quality='stepped', **{'from': T0 + 600.4, 'to': T0 + 1230})]
    assert cq.quality_at(T0 + 600, log) == 'stepped', 'recorded at .9 s, kept without its fraction'
    assert cq.quality_at(T0 + 599, log) == 'synchronized'
    assert cq.quality_at(T0 + 600.2, log) == 'synchronized', 'a time with its fraction is taken as it is'


def test_an_incident_carries_the_worst_quality_of_its_events(home, monkeypatch):
    stepped_then_clean()
    event = dict(kind='finding', severity='HIGH', source='network', rule_id='X', entities={})
    recorded = [dict(event, incident='aaa', at=at(300)), dict(event, incident='aaa', at=at(900)),
                dict(event, incident='aaa', at=at(1500)), dict(event, incident='bbb', at=at(300))]
    monkeypatch.setattr(tl, 'events', lambda **_: recorded)
    report = build()
    assert report['incident_gap'] is None
    assert {i['incident']: i['clock_quality'] for i in report['incidents']} == dict(aaa='stepped', bbb='synchronized')
    lines = {line.split(':')[0].split()[-1]: line for line in sr.text(report).splitlines() if '(seen by' in line}
    assert lines['aaa'].endswith('[clock stepped]') and '[clock' not in lines['bbb']
    assert sr.page(report).count('[clock stepped]') == 1
    assert 'clock_quality' not in tl.incidents(now=NOW)['incidents'][0], 'the timeline list is as it was'
    json.dumps(report)
