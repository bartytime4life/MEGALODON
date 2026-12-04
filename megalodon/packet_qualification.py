"""Common admission boundary for original and compacted packet evidence."""

import re

_INTERFACE = re.compile(r'[A-Za-z0-9_.:@-]{1,15}')
_CAPTURE_ID = re.compile(r'[a-f0-9]{32}')

QUALIFIED_RUN_SQL = """r.source IN ('jsonl','scapy') AND r.receipt_version=3 AND
 ((r.status='running' AND r.termination_reason IS NULL)
 OR (r.status='completed' AND r.termination_reason='source_exhausted')
 OR (r.status='incomplete' AND r.termination_reason='event_limit_reached')
 OR (r.status='failed' AND r.termination_reason IN ('failed','interrupted')))"""


def qualified_event_ids(db, first, last):
    return {row[0] for row in db.execute(
        'SELECT l.event_id FROM ingestion_run_events l JOIN ingestion_runs r ON r.id=l.run_id '
        'WHERE l.event_id>? AND l.event_id<=? AND '+QUALIFIED_RUN_SQL, (first,last))}


def qualified_receipt(receipt):
    pair=(receipt.get('status'),receipt.get('termination_reason'))
    return receipt.get('source') in {'jsonl','scapy'} and receipt.get('receipt_version')==3 and pair in {
        ('running',None),('completed','source_exhausted'),('incomplete','event_limit_reached'),
        ('failed','failed'),('failed','interrupted')}


def hud_capture_projection(entry):
    """Read an optional, run-bound receipt from a managed packet segment."""
    if entry.get('kind') != 'core' or entry.get('category') != 'packets' or entry.get('legacy') is not False:
        return None
    value = entry.get('hud_capture')
    keys = {'session', 'run_id', 'interface', 'interface_received', 'dropped', 'skipped'}
    if type(value) is not dict or set(value) != keys:
        return None
    if (type(value['session']) is not str or not _CAPTURE_ID.fullmatch(value['session'])
            or type(entry.get('id')) is not str or not _CAPTURE_ID.fullmatch(entry['id'])
            or type(value['interface']) is not str or not _INTERFACE.fullmatch(value['interface'])
            or type(value['run_id']) is not int or not 1 <= value['run_id'] < 2**53
            or (value['interface_received'] is None) != (value['dropped'] is None)
            or (value['skipped'] is None and value['dropped'] is not None)):
        return None
    for name in ('interface_received', 'dropped', 'skipped'):
        count = value[name]
        if count is not None and (type(count) is not int or not 0 <= count < 10**12):
            return None
    return dict(producer='tshark', segment=entry['id'], run_id=str(value['run_id']), interface=value['interface'],
                interface_received=value['interface_received'], dropped=value['dropped'], skipped=value['skipped'])


def matches_hud_capture(packet, capture):
    return packet['source'] == 'jsonl' and packet['run_id'] == capture['run_id']
