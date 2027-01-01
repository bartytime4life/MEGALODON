"""One fictional incident. Everything, including the restart snapshot, lives in memory."""
from __future__ import annotations

from concurrent.futures import Future
from datetime import datetime, timedelta, timezone
import json
import sys
from threading import Lock
from types import SimpleNamespace

from . import advisor, response_engine as engine, response_passes

SCHEMA = 'megalodon-defender-practice-v1'
START = datetime(2026, 12, 1, 12, tzinfo=timezone.utc)
RESUME = START + timedelta(minutes=20)
_one_at_a_time = Lock()


def _pass(state, records, now):
    # No playbooks, targets or host lookups. Even the normal guard constructor
    # would look up this account and the host's addresses.
    policy = engine._parse_policy(b'[response]\nmode="shadow"', 'practice')
    guards = SimpleNamespace(protected=frozenset(), own=frozenset())
    signal = engine.Signal('practice:canary:1', 'canary', 'CANARY_MODIFIED', 'CRITICAL',
                           engine._iso(START), 'Synthetic decoy file change.', {})
    if engine.decide(policy, state, [signal], now, guards=guards, observations=records):
        raise ValueError('unexpected decision')
    response_passes.note(state, now, [], read=[signal.source])
    return signal


def _exercise():
    state, records = {}, []
    original = _pass(state, records, START)
    first, = records
    if first['kind'] != 'finding' or first['signal'] != original.to_dict():
        raise ValueError('finding missing')

    # Start again with only serialized state, as though the worker restarted.
    state, records = json.loads(json.dumps([state, records]))
    if not engine._state_kept(state) or response_passes.view(state, RESUME, 1)['running'] is not False:
        raise ValueError('missing stale interval')
    _pass(state, records, RESUME)
    incident, = state['incidents']
    if records != [first] or incident['id'] != first['incident'] or incident['signals'] != [original.key]:
        raise ValueError('lost or duplicated evidence')
    coverage = response_passes.view(state, RESUME, 1)
    gap, = coverage['missing']
    if coverage['running'] is not True or gap != {'from': engine._iso(START), 'to': engine._iso(RESUME)}:
        raise ValueError('lost coverage gap')

    evidence = records[0]['signal']
    age = (RESUME - datetime.fromisoformat(evidence['observed_at'])).total_seconds() // 60
    case = advisor.make_case('linux', [(evidence['rule_id'], evidence['severity'], 1, age)])
    # An unanswered promise at its deadline simulates a timeout without a
    # provider, thread or sleep. Only Guardian's fixed rules supply the answer.
    try:
        Future().result(timeout=0)
    except TimeoutError:
        advice = advisor.advise(case)
    else:
        raise ValueError('expected timeout')
    finding, = advice['findings']
    step = advice['steps'][0]
    if (finding['rule'] != original.rule_id or finding['severity'] != original.severity
            or finding['count'] != 1 or advice['level'] != 'act_now'
            or step['id'] != 'was_it_you' or step['by'] != ['rules']):
        raise ValueError('unexpected advice')
    return dict(status='passed', incident_id=incident['id'], incident_count=len(state['incidents']),
                evidence_count=len(records), duplicate_count=2 - len(records), restarted=True,
                source=evidence['source'], evidence_id=evidence['key'], observed_at=evidence['observed_at'],
                severity=finding['severity'], urgency=advice['level'], rule=finding['rule'], reason=finding['means'],
                benign='A backup restore could also have changed the decoy file.', next_step=step['text'],
                gap_start=gap['from'], gap_end=gap['to'],
                gap_reason='The practice sensor stopped reporting. Events during this interval are unknown.',
                fallback='Simulated AI timeout. Guardian used fixed rules.', model_calls=0,
                action_status='not_attempted')


def run_practice():
    """Return a bounded receipt. Never wait behind another review or disclose exception text."""
    receipt = dict(schema=SCHEMA, synthetic=True)
    if not _one_at_a_time.acquire(blocking=False):
        return dict(receipt, status='busy', error='A practice incident is already running. Try again shortly.')
    try:
        return dict(receipt, **_exercise())
    except (ValueError, TypeError, KeyError, IndexError, AttributeError, OSError):
        return dict(receipt, status='failed', error='Practice could not verify the incident. Coverage remains unknown.')
    finally:
        _one_at_a_time.release()


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    if args in (['-h'], ['--help']):
        print('python -m megalodon.defender_practice\nRun one offline, synthetic incident in memory. No host checks.')
        return 0
    if args:
        print('Practice takes no inputs.', file=sys.stderr)
        return 2
    receipt = run_practice()
    print(json.dumps(receipt, sort_keys=True))
    return 0 if receipt['status'] == 'passed' else 1


if __name__ == '__main__':
    from . import execution_boundary

    execution_boundary.select_stage0()
    execution_boundary.confine()
    raise SystemExit(main())
