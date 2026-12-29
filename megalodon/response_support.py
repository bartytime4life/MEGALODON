"""Bounded, target-specific network/host support. Pure data checks; no collectors or actions."""
from datetime import datetime, timezone
import ipaddress
from itertools import islice
import json
import re

SCHEMA = 'megalodon-action-support-v1'
MAX_TARGETS = 2048
MAX_VALUES = 16
HOST_SOURCES = frozenset({'process_review', 'ancestry', 'rootkit', 'listeners', 'persistence', 'binaries',
                         'logwatch', 'devices', 'webroot', 'tamper', 'egress', 'credentials', 'logins',
                         'boot', 'ebpf', 'containers', 'hardening', 'packages', 'secrets', 'memory',
                         'canary', 'auth', 'web', 'malware', 'assistants'})
ENTITY = {'block_address': 'address', 'suspend_process': 'process', 'quarantine_file': 'file',
          'lock_account': 'account', 'disable_persistence': 'persistence', 'block_device': 'device'}
NAMESPACE = re.compile(r'(.+)@net:\[([0-9]{1,20})\]')
PROCESS = re.compile(r'([0-9]{1,10})@([0-9]{1,20}):(/.{0,4095})', re.S)
KINDS = frozenset(ENTITY.values()) | {'namespace_address', 'process_id'}


def moment(value):
    """An explicitly timezone-aware time, never an inferred receipt time."""
    if not isinstance(value, str) or len(value) > 64:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace('Z', '+00:00'))
        return parsed.astimezone(timezone.utc) if parsed.tzinfo and parsed.utcoffset() is not None else None
    except (ValueError, OverflowError):
        return None


def freshness(value, now, max_age):
    when = moment(value)
    if when is None:
        return 'observation time is missing or not timezone-aware'
    if when > now:
        return 'observation is in the future'
    if now - when > max_age:
        return 'observation is too old to act on'
    return None


def family(source):
    return 'network' if source == 'network' else 'host' if source in HOST_SOURCES else None


def canonical(kind, value):
    if kind not in KINDS or not isinstance(value, str) or not 0 < len(value) <= 512:
        return None
    try:
        if kind == 'address':
            address = ipaddress.ip_address(value)
            if address.is_unspecified or '%' in value:
                return None
            return str(address.ipv4_mapped or address) if address.version == 6 else str(address)
        if kind == 'namespace_address':
            match = NAMESPACE.fullmatch(value)
            address = canonical('address', match[1]) if match else None
            return f'{address}@net:[{int(match[2])}]' if address and int(match[2]) else None
        if kind == 'process_id':
            match = PROCESS.fullmatch(value)
            return f'{int(match[1])}@{int(match[2])}:{match[3]}' if match and int(match[1]) > 1 else None
    except ValueError:
        return None
    return value


def identity(action, target):
    kind = ENTITY.get(action)
    if action == 'block_address' and isinstance(target, str) and '@' in target:
        kind = 'namespace_address'
    if action == 'suspend_process' and isinstance(target, str) and PROCESS.fullmatch(target):
        kind = 'process_id'
    return kind, canonical(kind, target)


def _key(kind, target):
    return json.dumps([kind, target], separators=(',', ':'))


def _valid(record, now, max_age, blocked=()):
    if not isinstance(record, dict) or record.get('complete') is not True:
        return False
    source, key = record.get('source'), record.get('key')
    if not isinstance(source, str) or not family(source) or source in blocked:
        return False
    if not isinstance(key, str) or not 0 < len(key) <= 512:
        return False
    kind, target = record.get('entity'), record.get('target')
    return (isinstance(kind, str) and canonical(kind, target) == target and target is not None
            and not freshness(record.get('observed_at'), now, max_age)
            and not freshness(record.get('received_at'), now, max_age)
            and moment(record['observed_at']) <= moment(record['received_at']))


def remember(state, signals, now, max_age, digest, *, blocked=()):
    """At most one fresh witness per target and collection family; never inherit incident source counts."""
    blocked = set(blocked) | {s.source for s in signals if s.collection_complete is not True}
    saved = state.get('target_support') if state.get('support_policy_sha256') == digest else None
    saved = saved if isinstance(saved, dict) else {}
    kept = {}
    # Bound work on a damaged or legacy state as well as the output. No existing incident is promoted to proof.
    for token, records in islice(saved.items(), MAX_TARGETS):
        if not isinstance(records, dict):
            continue
        valid = {group: r for group, r in records.items() if group in ('network', 'host')
                 and _valid(r, now, max_age, blocked) and family(r['source']) == group
                 and token == _key(r['entity'], r['target'])}
        if valid:
            kept[token] = valid
    received = now.astimezone(timezone.utc).isoformat()
    for signal in signals:
        group = family(signal.source)
        if not group or signal.source in blocked or freshness(signal.observed_at, now, max_age):
            continue
        if not isinstance(signal.key, str) or not 0 < len(signal.key) <= 512:
            continue
        for kind in sorted(KINDS):
            if group == 'network' and kind == 'file':
                continue        # a bait note a decoy touch is linked to: packets are no witness of a file
            values = sorted(signal.entities.get(kind, ()))[:MAX_VALUES]
            for value in values:
                target = canonical(kind, value)
                if target is None:
                    continue
                token = _key(kind, target)
                record = dict(key=signal.key, source=signal.source, entity=kind, target=target,
                              observed_at=signal.observed_at, received_at=received, complete=True)
                records = kept.setdefault(token, {})
                old = records.get(group)
                if old is None or moment(old['observed_at']) < moment(record['observed_at']):
                    records[group] = record
        # Prune incrementally, so a large pass cannot make an unbounded temporary index.
        if len(kept) > 2 * MAX_TARGETS:
            kept = _newest(kept)
    state['target_support'] = _newest(kept)
    state['support_policy_sha256'] = digest
    return state['target_support']


def _newest(index):
    return dict(sorted(index.items(), key=lambda item: (
        max(moment(r['observed_at']) for r in item[1].values()), item[0]))[-MAX_TARGETS:])


def proof(index, action, target):
    kind, target = identity(action, target)
    records = index.get(_key(kind, target), {}) if target is not None else {}
    return dict(schema=SCHEMA, entity=kind, target=target,
                observations=[dict(records[group]) for group in ('network', 'host') if group in records])


def refusal(support, action, target, now, max_age):
    """Validate the saved proof again at the time of enforcement; labels and legacy booleans are insufficient."""
    kind, target = identity(action, target)
    reason = 'needs a second, independent source: fresh network and host support for this exact target'
    if target is None or not isinstance(support, dict) or support.get('schema') != SCHEMA \
            or (support.get('entity'), support.get('target')) != (kind, target):
        return reason
    records = support.get('observations')
    if not isinstance(records, list) or len(records) != 2:
        return reason
    if any(not _valid(r, now, max_age) or (r['entity'], r['target']) != (kind, target) for r in records):
        return reason
    if {family(r['source']) for r in records} != {'network', 'host'} or records[0]['key'] == records[1]['key']:
        return reason
    return None
