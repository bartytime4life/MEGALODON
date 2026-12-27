#!/usr/bin/env python3
"""Drive one red-team detection exercise against a lab the owner has declared, end to end but hands-off at the wire.

This is the convenience layer over three offline pieces that already exist:

  * ``megalodon.redteam``   -- the technique catalog and scorecard (knowledge and bookkeeping).
  * ``tools.lab_scenarios`` -- the written, pre-labelled scenario corpus.
  * ``tools.lab_runner``    -- ``plan`` (opens no socket) and ``execute`` (the gated live send).

``plan`` here freezes the labels and send plan for a small default suite -- one positive case per built simulation a
three-host lab can run -- records the exercise in the catalog, and prints the exact ``lab_runner execute`` command
each lab host must run. It never sends a packet and never runs ``execute`` for you: the live send stays the owner's
own per-host step, typed with ``--i-own-this-lab`` on a machine inside the lab. ``score`` writes MEGALODON's own
observed findings back into the catalog and reports detection coverage. Rules that only look like an attack once a
lab-only "outside" network stands in for the internet (data exfiltration, beaconing, the UDP and ICMP floods, the
many-source attacks) are captured but scored by the accuracy-receipt replay over the capture, not the live sensor,
which never applies that view; the live suite does not record them as misses.

    python tools/redteam_exercise.py plan  --catalog C.sqlite3 --lab LAB.json [--case ID ...] [--run-root DIR]
    python tools/redteam_exercise.py score --catalog C.sqlite3 --exercise EXERCISE_ID --observed FINDINGS.json
    python tools/redteam_exercise.py history --catalog C.sqlite3

LAB.json is a tools/lab_runner.py lab config carrying owner_authorization (template: docs/examples/redteam-lab.json),
already declared into the catalog with ``python tools/redteam.py targets --catalog C --config LAB.json``.
FINDINGS.json is a JSON list of the rule IDs MEGALODON raised during the exercise, from its own findings.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys

_TOOLS = Path(__file__).resolve().parent
_ROOT = _TOOLS.parent
sys.path.insert(0, str(_TOOLS))
sys.path.insert(0, str(_ROOT))
import lab_runner                                                   # noqa: E402
from megalodon import redteam                                       # noqa: E402

DEFAULT_SCENARIO = _ROOT / 'contracts/lab-scenarios/v1/attack-rehearsal.json'
# One positive case per built simulation a small three-host lab can run. Each trips one rule, so a clean run detects
# all of them. The many-source attacks (distributed flood, reflection, shared scan and shared guessing) and the
# 64-network case need a lab that owns dozens of addresses; add them with --case when your lab has the hosts.
DEFAULT_CASES = ('syn-flood-200-per-10s', 'port-scan-30-ports', 'dns-tunnel-length-64', 'host-sweep-30-hosts',
                 'password-guessing-30-tries', 'upload-120-mib-outside', 'beacon-every-30s',
                 'udp-flood-one-sender', 'ping-tunnel-900-large-pings')

# Rules whose traffic only looks like an attack once a lab-only "outside" network stands in for the internet. A
# running sensor never applies that view (megalodon/service.py builds its detector without LabNetworks), so these
# rules cannot fire against a live private-address lab; only the accuracy-receipt replay over the captured corpus
# applies the stand-in. Scoring them against live findings would record every run as a miss, so they are planned
# (the lab still sends them, so the capture is complete for the replay) but left out of the live expected set.
# The receipt path is exercised offline by tests/test_lab_scenarios.py, independently of any lab.
LAB_VIEW_ONLY = frozenset({
    'DATA_EXFILTRATION', 'SLOW_EXFILTRATION', 'BEACONING', 'BEACON_COMB', 'ICMP_TUNNEL', 'DIRECT_IP_CONNECT',
    'UDP_FLOOD', 'UDP_REFLECTION', 'DISTRIBUTED_SYN_FLOOD', 'SHARED_PORT_SCAN', 'DISTRIBUTED_BRUTE_FORCE',
})


def _observed(path: Path):
    raw = json.loads(path.read_bytes())
    if type(raw) is not list or any(type(item) is not str for item in raw):
        raise redteam.RedteamError('the observed-findings file must be a JSON list of rule IDs')
    return raw


def _positive_rules(scenario_bytes: bytes, case_ids) -> list[str]:
    raw = lab_runner.lab_scenarios.load(scenario_bytes)
    cases = {s['id']: s for s in raw['scenarios']}
    rules = set()
    for case_id in case_ids:
        case = cases.get(case_id)
        if case:
            rules.update(rule for rule, label in case['labels'].items() if label == 'positive')
    return sorted(rules)


def _plan(args) -> int:
    scenario_path = Path(args.scenario)
    scenario_bytes = scenario_path.read_bytes()
    config_bytes = Path(args.lab).read_bytes()
    config = lab_runner.load_config(config_bytes, require_authorization=True)   # owner authorization required to plan
    lab_id = config['lab_id']
    cases = args.case or list(DEFAULT_CASES)
    run_root = Path(args.run_root) if args.run_root else Path('redteam-runs')

    positives = _positive_rules(scenario_bytes, cases)
    # Only rules a live private-address sensor can actually raise are scored against its findings. The outside-view
    # rules are captured but proven by the receipt replay, not here, so they are not recorded as live misses.
    expected = [rule for rule in positives if rule not in LAB_VIEW_ONLY]
    replay_only = [rule for rule in positives if rule in LAB_VIEW_ONLY]
    exercise_id = redteam.start_exercise(args.catalog, lab_id, expected, note=f'cases: {", ".join(cases)}')
    print(f'Exercise {exercise_id} planned against lab {lab_id!r}. No packet was sent.')
    print(f'This suite should trip the live sensor: {", ".join(expected) or "nothing"}.')
    if replay_only:
        print('Captured but NOT scored live (they need the lab-only outside view, so only the accuracy-receipt')
        print(f'replay over the capture shows them, never a running sensor): {", ".join(replay_only)}.')
    print()
    print('1. START MEGALODON capture on your lab sensor FIRST -- it only sees traffic sent after it starts.')
    print('2. Then, on each lab host below, pick ONE shared UTC start and run its line')
    print('   (you type --i-own-this-lab yourself, on a machine inside the lab):\n')
    for case_id in cases:
        run_dir = run_root / exercise_id / case_id
        labels = lab_runner.plan(scenario_bytes, scenario_path.name, config_bytes, case_id, run_dir)
        labels_sha256 = hashlib.sha256((run_dir / 'labels.json').read_bytes()).hexdigest()
        print(f'  {case_id}: {labels["actions"]} action(s) from {len(labels["sources"])} lab host(s) -> {run_dir}')
        for source in labels['sources']:
            print(f'      python tools/lab_runner.py execute {run_dir} {args.lab} \\')
            print(f'        --source {source} --i-own-this-lab \\')
            print(f'        --labels-sha256 {labels_sha256} --start-at <UTC, within 24h, e.g. 2026-12-27T18:00:00Z>')
        print()
    print('3. When every run has finished, stop MEGALODON capture and record what it caught:')
    print(f'  python tools/redteam_exercise.py score --catalog {args.catalog} \\')
    print(f'    --exercise {exercise_id} --observed FINDINGS.json')
    return 0


def _score(args) -> int:
    result = redteam.record_results(args.catalog, args.exercise, _observed(Path(args.observed)))
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(f'Exercise:  {result["exercise_id"]}')
        print(f'Simulated: {", ".join(result["simulated"]) or "none"}')
        print(f'Detected:  {", ".join(result["detected"]) or "none"}')
        print(f'Missed:    {", ".join(result["missed"]) or "none"}')
        print('\n' + result['note'])
    return 1 if result['missed'] else 0


def _history(args) -> int:
    rows = redteam.exercises(args.catalog)
    if args.json:
        print(json.dumps(rows, indent=2))
        return 0
    if not rows:
        print('No exercises recorded yet.')
        return 0
    for ex in rows:
        if not ex['scored']:
            planned = ', '.join(r['rule_id'] for r in ex['results']) or 'nothing'
            print(f'{ex["id"]}  lab={ex["lab_id"]}  (planned, not scored yet): {planned}')
            continue
        detected = [r['rule_id'] for r in ex['results'] if r['detected']]
        missed = [r['rule_id'] for r in ex['results'] if not r['detected']]
        print(f'{ex["id"]}  lab={ex["lab_id"]}')
        print(f'    detected: {", ".join(detected) or "none"}    missed: {", ".join(missed) or "none"}')
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest='command', required=True)
    plan = sub.add_parser('plan', help='freeze labels and a send plan for the default suite; print the owner runbook')
    plan.add_argument('--catalog', type=Path, required=True)
    plan.add_argument('--lab', type=Path, required=True, help='an authorized, already-declared lab config')
    plan.add_argument('--scenario', type=Path, default=DEFAULT_SCENARIO)
    plan.add_argument('--case', action='append', help='a scenario case id; repeat for several (default: one per rule)')
    plan.add_argument('--run-root', type=Path, help='where run directories are written (default: redteam-runs/)')
    rate = sub.add_parser('score', help='record MEGALODON\'s observed findings for an exercise and report coverage')
    rate.add_argument('--catalog', type=Path, required=True)
    rate.add_argument('--exercise', required=True, help='the exercise id that plan printed')
    rate.add_argument('--observed', type=Path, required=True, help='JSON list of rule IDs MEGALODON raised')
    rate.add_argument('--json', action='store_true')
    past = sub.add_parser('history', help='list recorded exercises and their results')
    past.add_argument('--catalog', type=Path, required=True)
    past.add_argument('--json', action='store_true')
    args = parser.parse_args(argv)

    try:
        if args.command == 'plan':
            return _plan(args)
        if args.command == 'score':
            return _score(args)
        if args.command == 'history':
            return _history(args)
    except (redteam.RedteamError, lab_runner.LabRunError, lab_runner.lab_scenarios.ScenarioError,
            OSError, ValueError) as exc:
        print(f'redteam-exercise: {exc}', file=sys.stderr)
        return 2
    return 2


if __name__ == '__main__':
    raise SystemExit(main())
