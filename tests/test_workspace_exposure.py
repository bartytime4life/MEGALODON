"""Synthetic-only sharing review. No machine observations or network fixtures."""
from collections import Counter
import json
from pathlib import Path
import socket
import sqlite3
import subprocess
import sys

import pytest

from megalodon.workspace_exposure import assess, MAX_AGE_SECONDS

NOW = 1800000000
BIND = dict(instance=41, observed_at=NOW, scope='all', state='listening', owner='unique')
SHARE = dict(instance=41, observed_at=NOW, kind='file_share', basis='declared_root', category='ai_workspace')
REPLAY = Path(__file__).resolve().parents[1] / 'tools' / 'replay_workspace_exposure.py'


@pytest.mark.parametrize('category', ['home', 'project', 'ai_workspace', 'evidence', 'dedicated_export'])
@pytest.mark.parametrize('scope', ['all', 'specific', 'loopback'])
def test_review_depends_on_both_root_and_bind(scope, category):
    result = assess(dict(BIND, scope=scope), dict(SHARE, category=category), as_of=NOW)
    if category == 'dedicated_export':
        assert result['decision'] == ('NO_SIGNAL' if scope == 'loopback' else 'REVIEW')
    else:
        assert result['decision'] == ('REVIEW' if scope == 'loopback' else 'ELEVATED')
    assert result['matched_instance'] == 41 and result['served_root'] == category
    assert result['gaps'] == []


@pytest.mark.parametrize('listener,service,gap', [
    (None, SHARE, 'missing_listener'),
    (BIND, None, 'missing_service'),
    (dict(BIND, state='unknown'), SHARE, 'unknown_state'),
    (dict(BIND, scope='unknown'), SHARE, 'unknown_scope'),
    (dict(BIND, owner='unknown'), SHARE, 'owner_unknown'),
    (dict(BIND, owner='partial'), SHARE, 'owner_partial'),
    (dict(BIND, owner='multiple'), SHARE, 'owner_multiple'),
    (BIND, dict(SHARE, instance=42), 'unmatched_service'),
    (BIND, dict(SHARE, observed_at=NOW - 1), 'unmatched_service'),
])
def test_unrelated_or_partial_evidence_never_attaches_a_workspace(listener, service, gap):
    result = assess(listener, service, as_of=NOW)
    assert result['decision'] == 'UNKNOWN' and gap in result['gaps']
    assert result['matched_instance'] is None and result['served_root'] == 'unknown'
    assert 'ai_workspace' not in json.dumps(result)
    if listener:
        assert result['scope'] == listener['scope']


@pytest.mark.parametrize('service,decision', [
    (dict(SHARE, basis='cwd_only'), 'UNKNOWN'),
    (dict(SHARE, category='unknown'), 'UNKNOWN'),
    (dict(SHARE, basis='unknown', category='unknown'), 'UNKNOWN'),
    (dict(SHARE, basis='cwd_only', kind='unknown'), 'UNKNOWN'),
    (dict(SHARE, basis='cwd_only', kind='other'), 'NO_SIGNAL'),
])
def test_matched_process_alone_cannot_establish_served_root(service, decision):
    result = assess(BIND, service, as_of=NOW)
    assert result['decision'] == decision and result['served_root'] == 'unknown'
    assert 'ai_workspace' not in json.dumps(result)


def test_expiry_and_closure_override_even_matching_metadata():
    assert assess(BIND, SHARE, as_of=NOW + MAX_AGE_SECONDS)['decision'] == 'ELEVATED'
    for state, age, gaps in [('listening', 61, ['stale']), ('closed', 0, ['closed']),
                             ('closed', 61, ['closed', 'stale'])]:
        result = assess(dict(BIND, state=state), SHARE, as_of=NOW + age)
        assert result['decision'] == 'HISTORICAL' and result['gaps'] == gaps
        assert result['listener_age_seconds'] == age and result['matched_instance'] is None
        assert result['served_root'] == 'unknown'


@pytest.mark.parametrize('listener,service,clock', [
    ([], SHARE, NOW), (BIND, {}, NOW), (BIND, SHARE, True), (BIND, SHARE, 253402300800),
    (dict(BIND, instance=True), SHARE, NOW), (BIND, dict(SHARE, instance=65536), NOW),
    (dict(BIND, observed_at=-1), SHARE, NOW), (BIND, dict(SHARE, observed_at=NOW+1), NOW),
    (BIND, dict(SHARE, observed_at=float(NOW)), NOW), (dict(BIND, observed_at=True), SHARE, NOW),
    (dict(BIND, scope='private-marker'), SHARE, NOW), (BIND, dict(SHARE, category='private-marker'), NOW),
    (dict(BIND, address='private-marker'), SHARE, NOW), (BIND, dict(SHARE, path='private-marker'), NOW),
    (BIND, dict(SHARE, category=['home']), NOW), (BIND, dict(SHARE, kind='other'), NOW),
    (BIND, dict(SHARE, basis='unknown'), NOW), (None, dict(SHARE, basis='private-marker'), NOW),
])
def test_invalid_or_contradictory_input_refused_without_echo(listener, service, clock):
    with pytest.raises(ValueError) as error:
        assess(listener, service, as_of=clock)
    assert str(error.value) == 'Invalid synthetic workspace observation.'


def test_no_host_effects_or_input_mutation(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail('Unexpected host access')

    listener, share = BIND.copy(), SHARE.copy()
    with monkeypatch.context() as patch:
        for module, name in [(socket, 'socket'), (subprocess, 'Popen'), (sqlite3, 'connect'),
                             (Path, 'open'), (Path, 'stat'), (Path, 'iterdir')]:
            patch.setattr(module, name, forbidden)
        patch.setattr('builtins.open', forbidden)
        result = assess(listener, share, as_of=NOW)
    assert listener == BIND and share == SHARE
    assert result == assess(BIND, SHARE, as_of=NOW)


def test_replay_is_deterministic_bounded_and_synthetic(tmp_path):
    def run(*args):
        return subprocess.run([sys.executable, '-IB', str(REPLAY), *args], cwd=tmp_path,
                              capture_output=True, timeout=10, check=False)

    first = run('--json')
    assert first.returncode == 0 and first.stderr == b''
    assert first.stdout == run('--json').stdout and len(first.stdout) < 12000
    rows = json.loads(first.stdout)
    assert len({row['scenario'] for row in rows}) == 10
    assert Counter(row['decision'] for row in rows) == dict(
        ELEVATED=1, REVIEW=2, NO_SIGNAL=1, UNKNOWN=4, HISTORICAL=2)
    for row in rows:
        assert row['schema'] == 'megalodon-synthetic-workspace-review-v1'
        assert row['source'] == 'synthetic' and row['acceptance_authority'] is False
        assert row['disclosure'] == row['network_reach'] == row['ai_involvement'] == 'unknown'
        assert row['action_status'] == 'not_attempted'
    assert b'Synthetic workspace review' in run().stdout
    refused = run('private-marker')
    assert refused.returncode != 0 and b'private-marker' not in refused.stderr + refused.stdout
    assert list(tmp_path.iterdir()) == []
