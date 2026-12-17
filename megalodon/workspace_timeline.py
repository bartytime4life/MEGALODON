"""One bounded, synthetic workspace timeline. No sensor or incident-ledger access.

The fixture supplies explicit relationships. A case scopes one set of socket
lifetimes. A root ID refers to one declared export within that case. No joining
on process names, ports, directory categories or temporal proximity.
"""
from .workspace_exposure import MAX_AGE_SECONDS, _time, assess

MAX_EVENTS = 32
_SCHEMA = 'megalodon-synthetic-workspace-timeline-v1'
_SOURCES = {'child_started': 'ancestry', 'root_changed': 'integrity', 'listener_closed': 'listener'}
_INVALID = 'Invalid synthetic workspace timeline.'
_FIELDS = {'case_id', 'instance', 'ref', 'event', 'at'}


def _number(value):
    if type(value) is not int or not 1 <= value <= 65535:
        raise ValueError(_INVALID)
    return value


def _record(value):
    if type(value) is not dict or len(value) > 7:
        raise ValueError(_INVALID)
    row = value.copy()
    if any(type(k) is not str or len(k) > 16 for k in row):
        raise ValueError(_INVALID)
    return row


def _events(observations, as_of):
    """References are batch-wide. Only exact repeats may share a reference."""
    if type(observations) is not list or len(observations) > MAX_EVENTS:
        raise ValueError(_INVALID)
    batch = observations.copy()
    rows = {}
    for value in batch:
        row = _record(value)
        event = row.get('event')
        if type(event) is not str or len(event) > 16 or event not in _SOURCES:
            raise ValueError(_INVALID)
        fields = _FIELDS | {'root_id'} if event == 'root_changed' else _FIELDS
        if row.keys() != fields or _time(row['at']) > as_of:
            raise ValueError(_INVALID)
        for key in fields - {'at', 'event'}:
            _number(row[key])
        if rows.setdefault(row['ref'], row) != row:
            raise ValueError(_INVALID)
    return [rows[ref] for ref in sorted(rows)], len(batch) - len(rows)


def reconstruct(listener, service, observations, *, as_of):
    """Recompute the snapshot first. No caller-supplied decision is trusted."""
    binding = _record(listener)
    case_id = _number(binding.pop('case_id', None))
    sharing = root_id = None
    if service is not None:
        sharing = _record(service)
        if _number(sharing.pop('case_id', None)) != case_id:
            raise ValueError(_INVALID)
        if 'root_id' in sharing:
            root_id = _number(sharing.pop('root_id'))
    snapshot = assess(binding, sharing, as_of=as_of)
    declared = sharing is not None and sharing['basis'] == 'declared_root' and sharing['category'] != 'unknown'
    if declared != (root_id is not None):
        raise ValueError(_INVALID)
    rows, repeats = _events(observations, as_of)
    start = binding['observed_at']
    instance = snapshot['matched_instance']
    linked = instance is not None and snapshot['served_root'] != 'unknown'
    timeline, excluded, gaps = [], [], list(snapshot['gaps'])
    status = 'UNRESOLVED'
    if linked:
        status = 'OPEN_AT_SAMPLE'
        timeline.append(dict(ref=0, at=start, source='listener', event='sharing_observed'))
    elif not gaps:
        gaps.append('no_declared_share')

    # Determine closure before evaluating changes, regardless of input order.
    closures = {r['at'] for r in rows if linked and r['case_id'] == case_id
                and r['instance'] == instance and r['event'] == 'listener_closed'}
    if len(closures) > 1 or (closures and min(closures) <= start):
        raise ValueError(_INVALID)
    closed = next(iter(closures), None)
    if closed is not None:
        status = 'CLOSED'

    for row in rows:
        at, event = row['at'], row['event']
        if row['case_id'] != case_id:
            reason = 'other_case'
        elif not linked:
            reason = 'unresolved_share'
        elif row['instance'] != instance:
            reason = 'other_instance'
        elif as_of - at > MAX_AGE_SECONDS:
            reason = 'outside_window'
        elif event == 'root_changed' and row['root_id'] != root_id:
            reason = 'other_root'
        elif event == 'root_changed' and at < start:
            reason = 'before_snapshot'
        elif event == 'child_started' and at > start:
            reason = 'owner_started_late'
        elif event == 'root_changed' and closed is not None and at >= closed:
            reason = 'at_or_after_close'
        else:
            timeline.append(dict(ref=row['ref'], at=at, source=_SOURCES[event], event=event))
            continue
        excluded.append(dict(ref=row['ref'], reason=reason))

    # One uniquely identified owner cannot have two distinct start times.
    if len({r['at'] for r in timeline if r['event'] == 'child_started'}) > 1:
        raise ValueError(_INVALID)
    timeline.sort(key=lambda row: (row['at'], row['ref']))
    sources = {row['source'] for row in timeline}
    if linked:
        for source in ('ancestry', 'integrity'):
            if source not in sources:
                gaps.append('no_linked_' + source)
        if closed is None:
            gaps.append('no_closure_observed')
    return dict(schema=_SCHEMA, source='synthetic', case_id=case_id, as_of=as_of,
                status=status, snapshot=snapshot, timeline=timeline, excluded=excluded,
                duplicate_count=repeats, gaps=gaps,
                independent_corroboration=False, causality_established=False,
                action_status='not_attempted', acceptance_authority=False)
