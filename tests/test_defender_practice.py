"""The dashboard practice reads no files. Exercise real restart recovery separately."""
import json
import os

import pytest

from megalodon import advisor, defender_practice as practice, execution_boundary, response_engine as engine
from test_qwen_zero_effect import no_effects


def test_offline_practice_is_repeatable_and_has_no_effects(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail('practice reached a host or provider entry point')

    for module, names in ((engine, ('run', 'collect', '_account_name', 'own_addresses', 'owner_networks')),
                          (advisor, ('ask', 'models', '_call'))):
        for name in names:
            monkeypatch.setattr(module, name, forbidden)
    monkeypatch.setattr(execution_boundary, '_stage0_selected', False)
    monkeypatch.setattr(execution_boundary, '_effects_entered', False)
    execution_boundary.select_stage0()
    with no_effects(monkeypatch):
        result = practice.run_practice()
        assert result == practice.run_practice()
    assert result['schema'] == 'megalodon-defender-practice-v1'
    assert result['status'] == 'passed' and result['synthetic'] and result['restarted']
    assert result['incident_count'] == result['evidence_count'] == result['duplicate_count'] == 1
    assert result['evidence_id'] == 'practice:canary:1' and result['source'] == 'canary'
    assert result['observed_at'] == result['gap_start'] == '2026-12-01T12:00:00Z'
    assert result['gap_end'] == '2026-12-01T12:20:00Z' and 'unknown' in result['gap_reason']
    assert (result['rule'], result['severity'], result['urgency']) == ('CANARY_MODIFIED', 'CRITICAL', 'act_now')
    assert 'decoy' in result['reason'] and 'backup' in result['benign']
    assert result['next_step'] == advisor.STEPS['was_it_you']
    assert 'timeout' in result['fallback'] and result['model_calls'] == 0
    assert result['action_status'] == 'not_attempted' and len(json.dumps(result)) < 1200


def test_busy_does_not_enqueue_work():
    with practice._one_at_a_time:
        result = practice.run_practice()
    assert result['status'] == 'busy' and 'incident_id' not in result
    assert practice.run_practice()['status'] == 'passed'


@pytest.mark.parametrize('fault', ['lost', 'repeat', 'changed', 'dropped_gap', 'lowered', 'error'])
def test_practice_rejects_incomplete_or_inaccurate_results_and_releases_lock(monkeypatch, fault):
    real_pass, advise = practice._pass, advisor.advise

    def interrupted(state, records, now):
        signal = real_pass(state, records, now)
        if now == practice.RESUME:
            if fault == 'lost':
                records.clear()
            elif fault == 'repeat':
                records.extend(records)
            elif fault == 'changed':
                records[0]['signal']['observed_at'] = engine._iso(now)
            elif fault == 'dropped_gap':
                state['passes'] = state['passes'][-1:]
            elif fault == 'error':
                raise OSError('untrusted error text')
        return signal

    with monkeypatch.context() as patch:
        patch.setattr(practice, '_pass', interrupted)
        if fault == 'lowered':
            patch.setattr(advisor, 'advise', lambda case: dict(advise(case), level='watch'))
        result = practice.run_practice()
    assert result['status'] == 'failed' and result['synthetic']
    assert 'untrusted' not in json.dumps(result) and 'incident_id' not in result
    assert practice.run_practice()['status'] == 'passed'


@pytest.mark.skipif(os.name != 'posix', reason='the durable ledger uses POSIX owner-only files')
@pytest.mark.parametrize('already_written', [False, True])
def test_interrupted_observation_recovers_once_and_matches_guardian(tmp_path, monkeypatch, already_written):
    from megalodon import guardian_advice, timeline
    from megalodon.guardian import Guardian

    policy, ledger, state = (tmp_path / name for name in ('policy.toml', 'ledger.jsonl', 'state.json'))
    journal = tmp_path / 'journal.jsonl'
    engine._atomic_write(policy, b'[response]\nmode="shadow"')
    monkeypatch.setattr(engine, 'own_addresses', lambda root: set())
    monkeypatch.setattr(engine, '_account_name', lambda: 'practice')
    signal = practice._pass({}, [], practice.START)
    options = dict(policy_path=policy, ledger=ledger, state_path=state, root=str(tmp_path),
                   internal=(), protected=set(), signals=[signal])
    append = engine._append_ledger

    def interrupt(path, lines):
        assert path == engine.observations_path(ledger) and len(lines) == 1
        if already_written:
            append(path, lines)
        raise OSError('simulated interruption')

    with monkeypatch.context() as patch:
        patch.setattr(engine, '_append_ledger', interrupt)
        with pytest.raises(OSError, match='simulated interruption'):
            engine.run(**options, now=practice.START)
    committed = engine._read_state(state)['unwritten']
    assert len(committed) == 1 and committed[0]['lines'][0]['signal'] == signal.to_dict()
    report = engine.run(**options, now=practice.RESUME)
    assert report['carried_out'] == report['decisions'] == 0
    assert 'unwritten' not in engine._read_state(state)
    event, = timeline.events(ledger=ledger, journal=journal)
    receipt = practice.run_practice()
    assert event['incident'] == receipt['incident_id'] and event['key'] == receipt['evidence_id']
    assert event['observed_at'] == receipt['observed_at']
    desk = Guardian(policy=policy, ledger=ledger, response_state=state, journal=journal,
                    internal=(), protected=set(), clock=lambda: practice.RESUME)
    advice = guardian_advice.advise(event['incident'], desk=desk, traps=())
    finding, = advice['findings']
    assert finding['count'] == 1 and finding['minutes_ago'] == 20 and finding['means'] == receipt['reason']
    assert advice['level'] == receipt['urgency'] and advice['steps'][0]['text'] == receipt['next_step']
    assert advice['model'] is None and not journal.exists()


def test_cli_accepts_no_settings_or_destinations(capsys):
    assert practice.main(['--help']) == 0
    assert 'offline' in capsys.readouterr().out
    assert practice.main(['--model', 'untrusted']) == 2
    assert 'untrusted' not in capsys.readouterr().err
    assert practice.main([]) == 0
    assert json.loads(capsys.readouterr().out) == practice.run_practice()
