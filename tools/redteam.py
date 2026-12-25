#!/usr/bin/env python3
"""The red team's offline tools: build the technique catalog, read it, and score a finished lab exercise.

None of these touch a network or a target. Running a simulation against a declared lab is tools/lab_runner.py's
gated job. This tool only builds and reads the catalog and compares a run's observed findings with it.

    python tools/redteam.py build [--catalog PATH] [--overwrite]
    python tools/redteam.py coverage [--catalog PATH] [--json]
    python tools/redteam.py score --catalog PATH --observed FINDINGS.json [--json]

FINDINGS.json is a JSON list of the rule IDs MEGALODON raised during the exercise, from its own findings.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from megalodon import redteam                                       # noqa: E402

DEFAULT = Path('redteam-catalog.sqlite3')


def _observed(path: Path):
    raw = json.loads(path.read_bytes())
    if type(raw) is not list or any(type(r) is not str for r in raw):
        raise redteam.RedteamError('the observed-findings file must be a JSON list of rule IDs')
    return raw


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest='command', required=True)
    build = sub.add_parser('build', help='create the catalog database')
    build.add_argument('--catalog', type=Path, default=DEFAULT)
    build.add_argument('--overwrite', action='store_true', help='rebuild an existing catalog')
    show = sub.add_parser('coverage', help='list each rule, its ATT&CK techniques and whether a simulation is built')
    show.add_argument('--catalog', type=Path, default=DEFAULT)      # read from the rule catalog directly; no DB needed
    show.add_argument('--json', action='store_true')
    decl = sub.add_parser('targets', help='declare the lab hosts into the catalog from an authorized lab config, or show them')
    decl.add_argument('--catalog', type=Path, default=DEFAULT)
    decl.add_argument('--config', type=Path, help='a tools/lab_runner.py lab config with owner_authorization (see docs/examples/redteam-lab.json)')
    decl.add_argument('--show', action='store_true', help='print the hosts already declared')
    rate = sub.add_parser('score', help='compare a run\'s observed findings with the catalog')
    rate.add_argument('--catalog', type=Path, default=DEFAULT)
    rate.add_argument('--observed', type=Path, required=True, help='JSON list of rule IDs MEGALODON raised')
    rate.add_argument('--json', action='store_true')
    args = parser.parse_args(argv)

    try:
        if args.command == 'build':
            result = redteam.build_catalog(args.catalog, overwrite=args.overwrite)
            print(f'Wrote {result["path"]}: {result["techniques"]} technique rows over {result["rules"]} rules. '
                  f'Built simulations: {", ".join(result["ready"]) or "none yet"}.')
            return 0
        if args.command == 'coverage':
            rows = redteam.coverage()
            if args.json:
                print(json.dumps(rows, indent=2))
            else:
                for row in rows:
                    mark = {'ready': '[built]', 'planned': '[planned]'}[row['simulation_status']]
                    print(f'{mark:<10} {row["rule_id"]:<28} {row["attack_id"] or "-":<10} {row["attack_name"]}')
                built = sum(r['simulation_status'] == 'ready' for r in rows)
                print(f'\n{built} of {len(rows)} technique rows have a built simulation.')
            return 0
        if args.command == 'targets':
            if args.show or not args.config:
                for row in redteam.declared_targets(args.catalog):
                    print(f'{row["name"]:<20} {row["lab_id"]:<16} {row["note"]}')
                return 0
            import lab_runner
            config = lab_runner.load_config(args.config.read_bytes(), require_authorization=True)
            count = redteam.declare_targets(args.catalog, config)
            print(f'Declared {count} lab host(s) from {args.config}. Attacks are limited to these.')
            return 0
        if args.command == 'score':
            result = redteam.score(args.catalog, _observed(args.observed))
            if args.json:
                print(json.dumps(result, indent=2))
            else:
                print(f'Simulated: {", ".join(result["simulated"]) or "none"}')
                print(f'Detected:  {", ".join(result["detected"]) or "none"}')
                print(f'Missed:    {", ".join(result["missed"]) or "none"}')
                print('\n' + result['note'])
            return 1 if result['missed'] else 0
    except (redteam.RedteamError, OSError, ValueError) as exc:
        print(f'redteam: {exc}', file=sys.stderr)
        return 2
    return 2


if __name__ == '__main__':
    raise SystemExit(main())
