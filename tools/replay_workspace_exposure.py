"""Replay fixed synthetic file-sharing cases without reading any host observations."""
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from megalodon.workspace_exposure import assess, MAX_AGE_SECONDS
from megalodon.workspace_timeline import reconstruct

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


def _reviews(case_id):
    from megalodon import role_uses

    def note(ref, event, receipt):
        return dict(case_id=case_id, instance=1, ref=ref, event=event, activity_receipt=receipt)

    # Use only the nested metadata from the two offline role answers.
    held = role_uses.answer('label', 'green', {})['activity_receipt']
    if held['reason'] != 'OWNER_MODEL_BINDING_NOT_RECORDED':
        raise RuntimeError('This replay requires the unbound release.')
    anchor = note(0, 'sharing_observed', held)
    if case_id == 1:
        empty = role_uses.answer('manual', 'zzzz qqqq', {})['activity_receipt']
        # Fixed counterexamples. No callback, model or provider is invoked.
        waiting = dict(held, use='report', role='long_read', decision='ERROR', reason='GENERATION_FAILED',
                       role_authorized=True, generation_attempted=True, request_sent=True,
                       communication_confirmed=None, response_received=None)
        return [anchor, anchor.copy(), note(2, 'root_changed', waiting), note(3, 'listener_closed', empty),
                note(4, 'root_changed', held)]
    if case_id == 2:
        return [dict(anchor, case_id=1), dict(anchor, instance=2)]
    if case_id == 5:
        accepted = dict(held, decision='ANSWER', reason=None, role_authorized=None, generation_attempted=True,
                        request_sent=None, communication_confirmed=None, response_received=None,
                        reply_validation='accepted')
        rejected = dict(accepted, decision='DENY', reason='REPLY_REJECTED', role_authorized=True,
                        request_sent=True, communication_confirmed=True, response_received=True,
                        reply_validation='rejected')
        return [note(0, 'sharing_observed', accepted), note(2, 'root_changed', rejected)]
    return [anchor]


def timelines(*, decisions=False):
    """Explicit links are fictional. Each case deliberately reuses the same instance."""
    reports = []
    for case_id, name in enumerate(('Temporary workspace share', 'Unrelated observations',
                                    'Working directory only', 'Multiple owners',
                                    'Local export with simultaneous changes'), 1):
        binding = dict(case_id=case_id, observed_at=NOW, instance=1, scope='all', owner='unique', state='listening')
        share = dict(case_id=case_id, observed_at=NOW, instance=1, kind='file_share',
                     basis='declared_root', category='ai_workspace', root_id=7)
        owner = dict(case_id=case_id, instance=1, ref=1, event='child_started', at=NOW - 6)
        change = dict(case_id=case_id, instance=1, ref=2, event='root_changed', at=NOW + 9, root_id=7)
        close = dict(case_id=case_id, instance=1, ref=3, event='listener_closed', at=NOW + 24)
        events = [close, change, owner]
        if case_id == 1:
            events.extend([dict(change), dict(change, ref=4, at=NOW + 27)])
        elif case_id == 2:
            events = [dict(owner, instance=2), dict(change, root_id=8), dict(close, case_id=1)]
        elif case_id == 3:
            share.pop('root_id')
            share['basis'] = 'cwd_only'
        elif case_id == 4:
            binding['owner'] = 'multiple'
        else:
            binding['scope'] = 'loopback'
            share['category'] = 'dedicated_export'
            events = [owner, change, dict(change, ref=4)]
        if decisions:
            from megalodon.workspace_decisions import review
            report = review(binding, share, events, _reviews(case_id), as_of=NOW + 30)
        else:
            report = reconstruct(binding, share, events, as_of=NOW + 30)
        reports.append(dict(scenario=name, **report))
    return reports


if __name__ == '__main__':
    if sys.argv[1:] == ['--decisions', '--json']:
        print(json.dumps(timelines(decisions=True), indent=2))
    elif sys.argv[1:] == ['--decisions']:
        print('Synthetic reviewer notes | No model calls or action authority')
        for report in timelines(decisions=True):
            print(f"\n{report['scenario']} | Snapshot {report['snapshot']['decision']}")
            for note in report['review']['annotations']:
                receipt = note['activity_receipt']
                stages = ('request_sent', 'communication_confirmed', 'response_received')
                trace = ' / '.join({None: 'unknown', True: 'yes', False: 'no'}[receipt[k]] for k in stages)
                print(f"  #{note['ref']} {receipt['use']} {receipt['decision']} "
                      f"({receipt['reason'] or receipt['reply_validation']}) | write / headers / body: {trace}")
            for item in report['review']['excluded']:
                print(f"  Note set aside #{item['ref']}  {item['reason']}")
            if report['review']['duplicate_count']:
                print(f"  Repeated notes ignored: {report['review']['duplicate_count']}")
    elif sys.argv[1:] == ['--timeline', '--json']:
        print(json.dumps(timelines(), indent=2))
    elif sys.argv[1:] == ['--timeline']:
        print('Synthetic timelines | Times relative to the sharing snapshot. No causality inferred.')
        for report in timelines():
            snapshot = report['snapshot']
            start = report['as_of'] - snapshot['listener_age_seconds']
            print(f"\n{report['scenario']} | {report['status']} | Snapshot {snapshot['decision']}")
            for row in report['timeline']:
                print(f"  {row['at'] - start:+4}s  {row['source']:10} {row['event']}  #{row['ref']}")
            for row in report['excluded']:
                print(f"  Set aside #{row['ref']}  {row['reason']}")
            if report['duplicate_count']:
                print(f"  Repeated records ignored: {report['duplicate_count']}")
            if report['gaps']:
                print('  Gaps: ' + ', '.join(report['gaps']))
    elif sys.argv[1:] == ['--json']:
        print(json.dumps(replay(), indent=2))
    elif len(sys.argv) == 1:
        print('Synthetic workspace review | No live observations or host actions')
        for row in replay():
            print(f"{row['decision']:10}  {row['scenario']}")
            print('            ' + (', '.join(row['gaps']) or row['reason']))
        print('Network reach, disclosure and AI involvement remain unknown.')
    else:
        raise SystemExit('Usage: python -IB tools/replay_workspace_exposure.py [--timeline|--decisions] [--json]')
