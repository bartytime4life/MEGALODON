"""Attach synthetic review notes to retained workspace references, never as events.

A role receipt carries no incident key or time. Only an explicit fixture supplies
the association. This reader accepts a closed subset of the v1 metadata schema.
"""
from .role_uses import USES
from .workspace_timeline import reconstruct

MAX_NOTES = 8
_INVALID = 'Invalid synthetic workspace decision.'
_ROLES = {use: role for use, _, role in USES}
_LINK = {'case_id', 'instance', 'ref', 'event', 'activity_receipt'}
_EVENTS = ('child_started', 'sharing_observed', 'root_changed', 'listener_closed')
_TRANSPORT = ('request_sent', 'communication_confirmed', 'response_received')
_FLAGS = ('role_authorized', 'generation_attempted', 'action_verified', 'grants_authority', *_TRANSPORT)
_FIELDS = {'schema', 'use', 'role', 'decision', 'reason', 'reply_validation', 'action_state', *_FLAGS}
_UNKNOWN = (None, None, None)
_COMPLETE = (True, True, True)
_NO_SEND = (False, False, False)
_FAILURES = (_NO_SEND, _UNKNOWN, (True, None, None), (True, True, False), _COMPLETE)
_VALIDATIONS = {
    ('ANSWER', None): 'accepted',
    ('DENY', 'REPLY_REJECTED'): 'rejected',
    ('ABSTAIN', 'MODEL_ABSTAINED'): 'abstained',
    ('ERROR', 'GENERATION_FAILED'): 'not_run',
}


def _copy(value, fields):
    if type(value) is not dict or len(value) != len(fields):
        raise ValueError(_INVALID)
    row = value.copy()
    if any(type(k) is not str or len(k) > 32 for k in row) or row.keys() != fields:
        raise ValueError(_INVALID)
    return row


def _consistent(row):
    transport = tuple(row[k] for k in _TRANSPORT)
    key = row['decision'], row['reason']
    authorized = row['role_authorized']
    if row['generation_attempted'] is False:
        if transport != _NO_SEND or row['reply_validation'] != 'not_run':
            return False
        if key == ('DENY', 'OWNER_MODEL_BINDING_NOT_RECORDED'):
            return authorized is False
        return (key == ('ABSTAIN', 'NO_APPROVED_MATERIAL') and authorized is None
                and row['use'] in ('technique', 'label', 'manual'))
    if row['generation_attempted'] is not True or authorized is False:
        return False
    if key not in _VALIDATIONS or row['reply_validation'] != _VALIDATIONS[key]:
        return False
    # A callback can return a valid answer without observing any transport.
    if authorized is None:
        return transport == _UNKNOWN
    return transport in (_FAILURES if key[0] == 'ERROR' else (_UNKNOWN, _COMPLETE))


def _receipt(value):
    row = _copy(value, _FIELDS)
    for key, v in row.items():
        if key in _FLAGS:
            if v is not None and type(v) is not bool:
                raise ValueError(_INVALID)
        elif not (key == 'reason' and v is None) and (type(v) is not str or len(v) > 48):
            raise ValueError(_INVALID)
    if (row['schema'] != 'megalodon-role-activity-v1' or _ROLES.get(row['use']) != row['role']
            or row['action_state'] != 'not_attempted' or row['action_verified'] is not False
            or row['grants_authority'] is not False or not _consistent(row)):
        raise ValueError(_INVALID)
    return {k: row[k] for k in sorted(row)}


def _notes(values):
    if type(values) is not list or len(values) > MAX_NOTES:
        raise ValueError(_INVALID)
    batch = values.copy()
    unique = {}
    for value in batch:
        note = _copy(value, _LINK)
        for field in ('case_id', 'instance', 'ref'):
            number = note[field]
            if type(number) is not int or not (0 if field == 'ref' else 1) <= number <= 65535:
                raise ValueError(_INVALID)
        if type(note['event']) is not str or note['event'] not in _EVENTS:
            raise ValueError(_INVALID)
        receipt = note['activity_receipt'] = _receipt(note['activity_receipt'])
        key = note['case_id'], note['instance'], note['ref'], receipt['use']
        if unique.setdefault(key, note) != note:
            raise ValueError(_INVALID)
    return [unique[key] for key in sorted(unique)], len(batch) - len(unique)


def review(listener, service, observations, notes, *, as_of):
    """Recompute the timeline. Keep review decisions outside the evidence stream."""
    links, repeats = _notes(notes)
    report = reconstruct(listener, service, observations, as_of=as_of)
    retained = {row['ref']: row['event'] for row in report['timeline']}
    annotations, excluded = [], []
    for note in links:
        ref = note['ref']
        if note['case_id'] != report['case_id']:
            reason = 'other_case'
        elif not retained:
            reason = 'unresolved_share'
        elif note['instance'] != report['snapshot']['matched_instance']:
            reason = 'other_instance'
        elif ref not in retained:
            reason = 'event_not_retained'
        elif note['event'] != retained[ref]:
            reason = 'event_mismatch'
        else:
            annotations.append(dict(ref=ref, event=note['event'], activity_receipt=note['activity_receipt']))
            continue
        excluded.append(dict(ref=ref, reason=reason))
    return dict(report, schema='megalodon-synthetic-workspace-decisions-v1',
                review=dict(source='synthetic', annotations=annotations, excluded=excluded,
                            duplicate_count=repeats, grants_authority=False))
