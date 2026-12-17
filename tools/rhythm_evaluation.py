"""Synthetic evaluation of `megalodon rhythm check` against the live BEACONING interval rule.

Seeded and offline. Beacons are timers that sleep S shortened by up to j*S (the common implant jitter model),
optionally dropping callbacks. Benign series are Poisson and log-normal gaps. These measure the fit's behaviour
on synthetic timing only: they say nothing about real traffic, where browsers, chat clients and update checkers
also keep rhythms.

    python tools/rhythm_evaluation.py [--trials 300]
"""
from __future__ import annotations

import argparse
from dataclasses import asdict
import itertools
import json
import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from megalodon import rhythm_check as rc  # noqa: E402

T0 = 1_700_000_000.0


def timer(r, sleep, jitter, n, drop=0.0):
    t, out = T0, []
    for _ in range(n):
        if r.random() >= drop:
            out.append(t)
        t += sleep * (1 - r.random() * jitter)
    return out


def benign(r, kind, n):
    gaps = ([r.expovariate(1 / 60) for _ in range(n)] if kind == 'poisson'
            else [r.lognormvariate(4, 0.5 if kind == 'lognormal-0.5' else 1) for _ in range(n)])
    return [T0 + x for x in itertools.accumulate(gaps)]


BEACONS = [
    ('60 s, no jitter, 12 starts', lambda r: timer(r, 60, 0, 12)),
    ('60 s, 20% jitter, 20 starts', lambda r: timer(r, 60, .2, 20)),
    ('60 s, 35% jitter, 20 starts', lambda r: timer(r, 60, .35, 20)),
    ('60 s, 50% jitter, 24 starts', lambda r: timer(r, 60, .5, 24)),
    ('60 s, 60% jitter, 24 starts', lambda r: timer(r, 60, .6, 24)),
    ('60 s, 70% jitter, 24 starts', lambda r: timer(r, 60, .7, 24)),
    ('60 s, 10% jitter, 15% dropped, 30 starts', lambda r: timer(r, 60, .1, 30, .15)),
    ('5 min, 30% jitter, 15% dropped, 30 starts', lambda r: timer(r, 300, .3, 30, .15)),
    ('2 h, 10% jitter, 12 starts', lambda r: timer(r, 7200, .1, 12)),
    ('6 h, 30% jitter, 12 starts', lambda r: timer(r, 21600, .3, 12)),
]


def evaluate(trials: int) -> dict:
    rows = []
    for name, make in BEACONS:
        comb = rule = 0
        for seed in range(trials):
            times = make(random.Random(seed))
            comb += rc.fit(times) is not None
            rule += rc.interval_rule_sees(times)
        rows.append(dict(case=name, comb=comb / trials, interval_rule=rule / trials))
    false = []
    for kind in ('poisson', 'lognormal', 'lognormal-0.5'):
        for n in (10, 12, 14, 17, 25, 60):
            hits = sum(rc.fit(benign(random.Random(seed), kind, n)) is not None for seed in range(trials))
            false.append(dict(case=f'{kind}, {n} gaps', comb=hits / trials))
    return dict(schema='megalodon-rhythm-evaluation-v1', trials=trials, settings=asdict(rc.Settings()), beacons=rows, benign=false)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--trials', type=int, default=300)
    parser.add_argument('--json', action='store_true')
    args = parser.parse_args()
    result = evaluate(args.trials)
    if args.json:
        print(json.dumps(result, indent=2))
        return 0
    print(f"{'beacon case':44s} comb fit  interval rule")
    for row in result['beacons']:
        print(f"{row['case']:44s} {row['comb']:7.0%}  {row['interval_rule']:12.0%}")
    print(f"\n{'benign case':44s} false fits")
    for row in result['benign']:
        print(f"{row['case']:44s} {row['comb']:7.1%}")
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
