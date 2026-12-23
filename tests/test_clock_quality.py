"""Clock quality (#1421): synthetic synchronized, unsynchronized, forward-step, backward-step and unknown cases,
the interval labels they leave, and the timeline labels read from them. Nothing here reads or sets the real clock."""
from __future__ import annotations

import json

import pytest

from megalodon import clock_quality as cq
from megalodon import timeline as tl

BOOT = '11111111-2222-3333-4444-555555555555'
T0 = 1_800_000_000.0


def sync(state, daemons=('chronyd',), source='192.0.2.10'):
    return dict(state=state, basis='kernel (adjtimex)' if state != 'unknown' else None, daemons=list(daemons),
                source=source), ([] if state != 'unknown' else ['the kernel\'s synchronization state could not be read'])


def run(tmp_path, boottime, realtime, state='synchronized', boot=BOOT):
    return cq.check(tmp_path / 'clock.json', tmp_path / 'clock.jsonl', reading=(boot, boottime, realtime),
                    sync=sync(state))


def intervals(tmp_path):
    return cq.read_intervals(tmp_path / 'clock.jsonl')


def test_synchronized_runs_leave_a_synchronized_interval(tmp_path):
    first = run(tmp_path, 100.0, T0)
    assert first['findings'] == [] and first['interval'] is None
    assert any('first clock check' in g for g in first['gaps'])
    second = run(tmp_path, 1000.0, T0 + 900.2)           # 0.2 s drift in 900 s: within slewing
    assert second['findings'] == []
    assert second['interval']['quality'] == 'synchronized'
    assert cq.quality_at(T0 + 450, intervals(tmp_path)) == 'synchronized'
    assert oct((tmp_path / 'clock.json').stat().st_mode & 0o777) == '0o600'
    assert oct((tmp_path / 'clock.jsonl').stat().st_mode & 0o777) == '0o600'


def test_unsynchronized_interval_is_labelled_and_losing_sync_is_a_finding(tmp_path):
    run(tmp_path, 100.0, T0)
    result = run(tmp_path, 1000.0, T0 + 900.0, state='unsynchronized')
    assert [f['rule_id'] for f in result['findings']] == ['CLOCK_SYNC_LOST']
    assert result['interval']['quality'] == 'unsynchronized'
    # Staying unsynchronized is labelled but not found again.
    again = run(tmp_path, 1900.0, T0 + 1800.0, state='unsynchronized')
    assert again['findings'] == [] and again['interval']['quality'] == 'unsynchronized'


def test_a_backward_step_is_found_with_its_size(tmp_path):
    run(tmp_path, 100.0, T0)
    result = run(tmp_path, 1000.0, T0 + 900.0 - 3600.0)    # set back an hour
    [finding] = result['findings']
    assert finding['rule_id'] == 'CLOCK_STEPPED_BACK' and finding['severity'] == 'HIGH'
    assert finding['step_seconds'] == pytest.approx(-3600.0)
    assert result['interval']['quality'] == 'stepped'
    # The overlapping span is labelled stepped wherever it falls.
    assert cq.quality_at(T0 - 1000, intervals(tmp_path)) == 'stepped'


def test_a_forward_step_is_found_with_its_size(tmp_path):
    run(tmp_path, 100.0, T0)
    result = run(tmp_path, 160.0, T0 + 60.0 + 7.5)
    [finding] = result['findings']
    assert finding['rule_id'] == 'CLOCK_STEPPED_FORWARD' and finding['step_seconds'] == pytest.approx(7.5)


def test_slewing_within_500_ppm_is_not_a_step():
    previous = dict(boottime=0.0, realtime=T0)
    assert cq.measure_step(previous, 86_400.0, T0 + 86_400.0 + 40.0)[0] is None     # 40 s a day < 1 + 43.2
    assert cq.measure_step(previous, 86_400.0, T0 + 86_400.0 + 50.0)[0] == pytest.approx(50.0)


def test_unknown_state_and_a_restart_are_labelled_unknown_never_synchronized(tmp_path):
    run(tmp_path, 100.0, T0)
    unknown = run(tmp_path, 1000.0, T0 + 900.0, state='unknown')
    assert unknown['interval']['quality'] == 'unknown' and unknown['findings'] == []
    restarted = run(tmp_path, 50.0, T0 + 2000.0, boot='99999999-0000-0000-0000-000000000000')
    assert any('restarted' in g for g in restarted['gaps'])
    assert restarted['findings'] == [] and restarted['interval']['quality'] == 'unknown'
    # A moment no interval covers is unknown; with no log at all nothing is said.
    assert cq.quality_at(T0 - 10 ** 6, intervals(tmp_path)) == 'unknown'
    assert cq.quality_at(T0, None) is None


def test_chronyc_tracking_is_parsed_and_its_state_read():
    line = ('C0000201,192.0.2.1,3,1765929600.123,-0.000012,0.000003,0.000020,-12.5,0.001,0.02,0.01,0.002,64.5,'
            'Normal\n')
    parsed = cq.parse_chronyc_tracking(line)
    assert parsed == dict(source='192.0.2.1', stratum=3, offset_seconds=-0.000012, leap='Normal',
                          state='synchronized')
    assert cq.parse_chronyc_tracking(line.replace('Normal', 'Not synchronised'))['state'] == 'unsynchronized'
    assert cq.parse_chronyc_tracking('garbage') is None


def test_synchronization_reports_daemons_and_gaps_without_changing_anything(tmp_path):
    (tmp_path / 'run/systemd/timesync').mkdir(parents=True)
    (tmp_path / 'run/systemd/timesync/synchronized').write_text('')
    (tmp_path / 'etc/systemd').mkdir(parents=True)
    (tmp_path / 'etc/systemd/timesyncd.conf').write_text('[Time]\nNTP=ntp.example.test\nFallbackNTP=a.test b.test\n')
    result, gaps = cq.synchronization(str(tmp_path), kernel=lambda: None, daemons=['systemd-timesyncd'])
    assert result['state'] == 'synchronized' and result['basis'] == 'systemd-timesyncd flag'
    assert result['configured_servers'] == dict(ntp=['ntp.example.test'], fallback=['a.test', 'b.test'])
    assert any('synchronization state could not be read' in g for g in gaps)
    nothing, gaps = cq.synchronization(str(tmp_path), kernel=lambda: None, daemons=[])
    assert nothing['state'] == 'unknown' and any('no time synchronization daemon' in g for g in gaps)


def test_a_state_file_changed_by_hand_is_refused(tmp_path):
    state = tmp_path / 'clock.json'
    state.write_text(json.dumps(dict(schema=cq.SCHEMA, boottime='x', realtime=1, boot_id=None, sync='synchronized')))
    state.chmod(0o600)
    with pytest.raises(cq.ClockError):
        run(tmp_path, 1.0, T0)


def test_timeline_events_carry_the_clock_label(tmp_path):
    run(tmp_path, 100.0, T0)
    run(tmp_path, 160.0, T0 + 60.0 + 30.0)                   # stepped interval T0 .. T0 + 90
    at = lambda s: cq._iso(s).replace('.00Z', 'Z')
    result = dict(action='show', incident='abc', incidents=[], events=[
        dict(kind='action', at=at(T0 + 30), status='applied', action='notify'),
        dict(kind='action', at=at(T0 + 9999), status='applied', action='notify')])
    tl.label_clock(result, tmp_path / 'clock.jsonl')
    assert [e['clock_quality'] for e in result['events']] == ['stepped', 'unknown']
    assert '[clock stepped]' in tl.text(result) and '[clock stepped]' in tl.page(result)
    bare = tl.label_clock(dict(action='show', incident='abc', incidents=[], events=[]), tmp_path / 'missing.jsonl')
    assert bare['clock_quality'].startswith('not recorded')


def test_a_backward_step_labels_times_stamped_before_it(tmp_path):
    """Checks at T and T + 890 with 900 boot seconds between them: a time stamped T + 895, just before the clock
    went back 10 s, lies past the second reading and must still read as stepped, even after a later clean check."""
    run(tmp_path, 100.0, T0)
    stepped = run(tmp_path, 1000.0, T0 + 890.0)
    assert stepped['findings'][0]['rule_id'] == 'CLOCK_STEPPED_BACK'
    run(tmp_path, 1900.0, T0 + 1790.0)
    assert cq.quality_at(T0 + 895, intervals(tmp_path)) == 'stepped'


def test_a_clock_check_with_its_own_files_leaves_the_machine_record_alone(tmp_path, monkeypatch):
    from megalodon import cli, results
    monkeypatch.setattr(results, 'DEFAULT_FOLDER', str(tmp_path / 'results'))
    monkeypatch.setattr(cq, 'synchronization', lambda root: sync('synchronized'))
    with pytest.raises(SystemExit):
        cli.entry(['clock', 'check', '--state', str(tmp_path / 's.json'), '--log', str(tmp_path / 'l.jsonl')])
    assert not (tmp_path / 'results/clock.json').exists()


def test_timesyncd_drop_ins_merge_in_file_name_order_across_folders(tmp_path):
    vendor = tmp_path / 'usr/lib/systemd/timesyncd.conf.d'
    local = tmp_path / 'etc/systemd/timesyncd.conf.d'
    vendor.mkdir(parents=True)
    local.mkdir(parents=True)
    (tmp_path / 'etc/systemd/timesyncd.conf').write_text('[Time]\nNTP=main.test\n')
    (vendor / '10-vendor.conf').write_text('[Time]\nNTP=vendor.test\n')
    (local / '90-local.conf').write_text('[Time]\nNTP=\nNTP=local.test\n')
    (vendor / '50-masked.conf').write_text('[Time]\nFallbackNTP=hidden.test\n')
    (local / '50-masked.conf').write_text('[Time]\nFallbackNTP=shown.test\n')
    assert cq.timesyncd_servers(str(tmp_path)) == dict(ntp=['local.test'], fallback=['shown.test'])
    (local / '90-local.conf').write_text('[Time]\nNTP=extra.test\n')
    assert cq.timesyncd_servers(str(tmp_path))['ntp'] == ['main.test', 'vendor.test', 'extra.test']
