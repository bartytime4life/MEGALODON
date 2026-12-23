"""Offline checks for workspace timeline links and their limits."""
import itertools
import json
from pathlib import Path
import socket
import sqlite3
import subprocess
import sys

import pytest

from megalodon.workspace_timeline import MAX_EVENTS, reconstruct

BIND = dict(case_id=1, instance=2, observed_at=100, owner='unique', scope='all', state='listening')
SHARE = dict(case_id=1, instance=2, observed_at=100, kind='file_share', basis='declared_root',
             category='ai_workspace', root_id=3)
START = dict(case_id=1, instance=2, ref=1, event='child_started', at=90)
CHANGE = dict(case_id=1, instance=2, ref=2, event='root_changed', root_id=3, at=110)
CLOSE = dict(case_id=1, instance=2, ref=3, event='listener_closed', at=120)
SCRIPT = Path(__file__).resolve().parents[1] / 'tools' / 'replay_workspace_exposure.py'


def test_permutation_duplicate_and_close_do_not_change_snapshot():
    observations = [CLOSE, CHANGE, START, CHANGE.copy(), dict(CHANGE, ref=4, at=120)]
    result = reconstruct(BIND, SHARE, observations, as_of=130)
    for order in itertools.permutations(observations):
        assert reconstruct(BIND, SHARE, list(order), as_of=130) == result
    assert result['status'] == 'CLOSED' and result['duplicate_count'] == 1
    assert result['snapshot'] == reconstruct(BIND, SHARE, [], as_of=130)['snapshot']
    assert result['excluded'] == [dict(ref=4, reason='at_or_after_close')]
    assert result['gaps'] == []
    assert [(r['at'], r['source'], r['ref']) for r in result['timeline']] == [
        (90, 'ancestry', 1), (100, 'listener', 0), (110, 'integrity', 2), (120, 'listener', 3)]


def test_same_second_is_stable_without_upgrading_local_export():
    result = reconstruct(dict(BIND, scope='loopback'), dict(SHARE, category='dedicated_export'),
                         [dict(CHANGE, ref=9), CHANGE, START], as_of=130)
    assert result['snapshot']['decision'] == 'NO_SIGNAL'
    assert result['status'] == 'OPEN_AT_SAMPLE'
    assert [r['ref'] for r in result['timeline']] == [1, 0, 2, 9]
    assert result['gaps'] == ['no_closure_observed']
    assert result['causality_established'] is result['independent_corroboration'] is False


@pytest.mark.parametrize('row,reason', [
    (dict(CHANGE, case_id=4), 'other_case'),
    (dict(CLOSE, instance=3), 'other_instance'),
    (dict(CHANGE, root_id=4), 'other_root'),
    (dict(CHANGE, at=99), 'before_snapshot'),
    (dict(START, at=101), 'owner_started_late'),
    (dict(START, at=69), 'outside_window'),
])
def test_nearby_or_unrelated_records_stay_separate(row, reason):
    result = reconstruct(BIND, SHARE, [row], as_of=130)
    assert result['excluded'] == [dict(ref=row['ref'], reason=reason)]
    assert [r['ref'] for r in result['timeline']] == [0]
    assert result['gaps'] == ['no_linked_ancestry', 'no_linked_integrity', 'no_closure_observed']
    assert result['status'] == 'OPEN_AT_SAMPLE'


@pytest.mark.parametrize('listener,service,as_of', [
    (dict(BIND, owner='partial'), SHARE, 130),
    (dict(BIND, owner='multiple'), SHARE, 130),
    (dict(BIND, state='closed'), SHARE, 130),
    (BIND, None, 130), (BIND, SHARE, 161),
    (BIND, dict(SHARE, observed_at=99), 130),
    (BIND, dict(SHARE, instance=7), 130),
    (BIND, dict(case_id=1, instance=2, observed_at=100, kind='file_share', basis='cwd_only', category='home'), 130),
    (BIND, dict(case_id=1, instance=2, observed_at=100, kind='other', basis='unknown', category='unknown'), 130),
])
def test_without_a_resolved_share_no_annotation_is_attached(listener, service, as_of):
    result = reconstruct(listener, service, [START, CHANGE, CLOSE], as_of=as_of)
    assert result['status'] == 'UNRESOLVED' and result['timeline'] == []
    assert result['gaps'] and result['snapshot']['served_root'] == 'unknown'
    assert result['excluded'] == [dict(ref=n, reason='unresolved_share') for n in (1, 2, 3)]


@pytest.mark.parametrize('observations', [
    None, [None], (START,), [START] * (MAX_EVENTS + 1),
    [dict(START, ref=0)], [dict(START, instance=False)], [dict(START, case_id=65536)],
    [dict(CHANGE, root_id=True)], [dict(START, event='private-marker')],
    [dict(START, path='private-marker')], [dict(START, at=90.0)], [dict(START, at=131)],
    [dict(CLOSE, at=99)], [dict(CLOSE, at=100)], [CLOSE, dict(CLOSE, ref=5, at=121)],
    [START, dict(START, at=91)], [START, dict(START, ref=42, at=91)], [dict(CHANGE, ref=1), START],
    [dict(START, root_id=3)], [dict(START, event='root_changed')],
])
def test_reject_whole_batch_without_echo(observations):
    with pytest.raises(ValueError) as error:
        reconstruct(BIND, SHARE, observations, as_of=130)
    assert 'private-marker' not in str(error.value)


@pytest.mark.parametrize('change', [
    {'case_id': 2}, {'root_id': None}, {'case_id': True}, {'root_id': -1},
    {'basis': 'cwd_only'}, {'decision': 'ELEVATED'},
])
def test_untrusted_anchor_cannot_supply_a_verdict_or_replace_a_case(change):
    with pytest.raises(ValueError):
        reconstruct(BIND, dict(SHARE, **change), [CHANGE], as_of=130)


def test_window_and_batch_limits_with_no_host_effects(monkeypatch):
    def denied(*args, **kwargs):
        pytest.fail('Unexpected host access')

    rows = [dict(START, at=70)] * MAX_EVENTS
    inputs = [BIND, SHARE, rows]
    before = json.dumps(inputs)
    with monkeypatch.context() as patch:
        for module, name in [(socket, 'socket'), (subprocess, 'Popen'), (sqlite3, 'connect'),
                             (Path, 'open'), (Path, 'stat'), (Path, 'iterdir')]:
            patch.setattr(module, name, denied)
        patch.setattr('builtins.open', denied)
        result = reconstruct(*inputs, as_of=130)
    assert before == json.dumps(inputs)
    assert result['duplicate_count'] == MAX_EVENTS - 1
    assert [r['ref'] for r in result['timeline']] == [1, 0]


def test_fixed_replay_uses_only_synthetic_cases(tmp_path):
    def run(*args):
        return subprocess.run([sys.executable, '-IB', str(SCRIPT), '--timeline', *args],
                              capture_output=True, cwd=tmp_path, timeout=10, check=False)

    assert b'Synthetic timelines' in run().stdout
    output = run('--json')
    assert output.returncode == 0 and output.stdout == run('--json').stdout
    cases = json.loads(output.stdout)
    assert [len(c['timeline']) for c in cases] == [4, 1, 0, 0, 4]
    assert [len(c['excluded']) for c in cases] == [1, 3, 3, 3, 0]
    for case in cases:
        assert case['source'] == 'synthetic' and case['action_status'] == 'not_attempted'
        assert case['acceptance_authority'] is False
        assert case['snapshot']['ai_involvement'] == case['snapshot']['disclosure'] == 'unknown'
    refused = run('private-marker')
    assert refused.returncode != 0 and b'private-marker' not in refused.stderr + refused.stdout
    assert not list(tmp_path.iterdir())
