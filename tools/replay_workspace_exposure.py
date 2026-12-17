"""Replay fixed synthetic file-sharing cases without reading any host observations."""
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from megalodon.workspace_exposure import assess, MAX_AGE_SECONDS

NOW = 1800000000


def replay():
    listener = dict(observed_at=NOW, instance=1, scope='all', owner='unique', state='listening')
    share = dict(observed_at=NOW, instance=1, kind='file_share', basis='declared_root', category='ai_workspace')
    export = dict(share, category='dedicated_export')
    local = dict(listener, scope='loopback')
    cases = [
        ('Local development export', local, export, 'NO_SIGNAL'),
        ('Export on a chosen network interface', dict(listener, scope='specific'), export, 'REVIEW'),
        ('Workspace on all interfaces', listener, share, 'ELEVATED'),
        ('Same workspace limited to loopback', local, share, 'REVIEW'),
        ('Only the working directory is known', listener, dict(share, basis='cwd_only'), 'UNKNOWN'),
        ('Multiple possible owners', dict(listener, owner='multiple'), share, 'UNKNOWN'),
        ('Different service instance', listener, dict(share, instance=2), 'UNKNOWN'),
        ('Missing service observation', listener, None, 'UNKNOWN'),
        ('Closed temporary listener', dict(listener, state='closed'), None, 'HISTORICAL'),
        ('Old snapshot', dict(listener, observed_at=NOW - MAX_AGE_SECONDS - 1),
         dict(share, observed_at=NOW - MAX_AGE_SECONDS - 1), 'HISTORICAL'),
    ]
    results = []
    for name, binding, service, expected in cases:
        result = assess(binding, service, as_of=NOW)
        if result['decision'] != expected:
            raise RuntimeError('Unexpected synthetic workspace decision.')
        results.append(dict(scenario=name, **result))
    return results


if __name__ == '__main__':
    if sys.argv[1:] == ['--json']:
        print(json.dumps(replay(), indent=2))
    elif len(sys.argv) == 1:
        print('Synthetic workspace review | No live observations or host actions')
        for row in replay():
            print(f"{row['decision']:10}  {row['scenario']}")
            print('            ' + (', '.join(row['gaps']) or row['reason']))
        print('Network reach, disclosure and AI involvement remain unknown.')
    else:
        raise SystemExit('Usage: python -IB tools/replay_workspace_exposure.py [--json]')
