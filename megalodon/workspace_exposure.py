"""Review one pair of synthetic, categorized observations. No collector or response path.

An instance number denotes one listener incarnation within one fixture, never a PID,
a port or a reusable host identifier. Time and identity are supplied by the fixture.
"""

SCHEMA = 'megalodon-synthetic-workspace-review-v1'
MAX_AGE_SECONDS = 60  # Replay convention, not a measured sensor guarantee.
_LISTENER = {
    'scope': ('loopback', 'specific', 'all', 'unknown'),
    'state': ('listening', 'closed', 'unknown'),
    'owner': ('unique', 'partial', 'multiple', 'unknown'),
}
_SERVICE = {
    'kind': ('file_share', 'other', 'unknown'),
    'basis': ('declared_root', 'cwd_only', 'unknown'),
    'category': ('dedicated_export', 'home', 'ai_workspace', 'project', 'evidence', 'unknown'),
}
_INVALID = 'Invalid synthetic workspace observation.'


def _time(value):
    if type(value) is not int or not 0 <= value <= 253402300799:
        raise ValueError(_INVALID)
    return value


def _snapshot(record, fields, as_of):
    if record is None:
        return None
    if type(record) is not dict or len(record) != len(fields) + 2:
        raise ValueError(_INVALID)
    record = record.copy()
    if (any(type(key) is not str for key in record)
            or record.keys() != fields.keys() | {'instance', 'observed_at'}
            or type(record['instance']) is not int or not 1 <= record['instance'] <= 65535
            or _time(record['observed_at']) > as_of):
        raise ValueError(_INVALID)
    for name, allowed in fields.items():
        value = record[name]
        if type(value) is not str or value not in allowed:
            raise ValueError(_INVALID)
    return record


def assess(listener, service, *, as_of):
    """Return a bounded synthetic review. None means a missing observation.

    Both records must refer to the same instance in the same snapshot. A
    working directory, even one labeled sensitive, cannot establish a share.
    """
    _time(as_of)
    listener = _snapshot(listener, _LISTENER, as_of)
    service = _snapshot(service, _SERVICE, as_of)
    if service and ((service['basis'] == 'unknown' and service['category'] != 'unknown')
                    or (service['basis'] == 'declared_root' and service['kind'] != 'file_share')):
        raise ValueError(_INVALID)

    gaps = []
    scope = listener['scope'] if listener else 'unknown'
    age = as_of - listener['observed_at'] if listener else None
    result = dict(schema=SCHEMA, source='synthetic', as_of=as_of, listener_age_seconds=age,
                  scope=scope, matched_instance=None, served_root='unknown', gaps=gaps, network_reach='unknown',
                  disclosure='unknown', ai_involvement='unknown', action_status='not_attempted',
                  acceptance_authority=False)

    def review(decision, reason):
        return dict(result, decision=decision, reason=reason)

    if not listener:
        gaps.append('missing_listener')
        return review('UNKNOWN', 'No listener observation to associate with a service.')
    if listener['state'] == 'closed' or age > MAX_AGE_SECONDS:
        if listener['state'] == 'closed':
            gaps.append('closed')
        if age > MAX_AGE_SECONDS:
            gaps.append('stale')
        return review('HISTORICAL', 'Obtain a fresh observation before assessing current sharing.')

    if listener['state'] == 'unknown':
        gaps.append('unknown_state')
    if scope == 'unknown':
        gaps.append('unknown_scope')
    if listener['owner'] != 'unique':
        gaps.append('owner_' + listener['owner'])
    if not service:
        gaps.append('missing_service')
    elif (listener['instance'], listener['observed_at']) != (service['instance'], service['observed_at']):
        gaps.append('unmatched_service')
    if gaps:
        return review('UNKNOWN', 'Review the bind separately and resolve missing or conflicting evidence.')

    result['matched_instance'] = listener['instance']
    if service['kind'] == 'other':
        return review('NO_SIGNAL', 'The matched service is outside this file-sharing review.')
    if service['kind'] == 'unknown':
        gaps.append('unknown_service')
    if service['basis'] == 'cwd_only':
        gaps.append('working_directory_only')
    elif service['basis'] != 'declared_root' or service['category'] == 'unknown':
        gaps.append('unknown_root')
    if gaps:
        return review('UNKNOWN', 'Verify the configured sharing root before drawing conclusions.')

    result['served_root'] = service['category']
    if service['category'] != 'dedicated_export':
        if scope != 'loopback':
            return review('ELEVATED', 'Review the sensitive sharing root and intended network scope.')
        return review('REVIEW', 'Check whether local clients should have access to this sensitive root.')
    if scope != 'loopback':
        return review('REVIEW', 'Verify the intended audience for the dedicated export.')
    return review('NO_SIGNAL', 'Loopback and a dedicated export produced no workspace warning.')
