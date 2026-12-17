"""Bounded, local, read-only story inputs. No rule execution or model output."""
from __future__ import annotations

from collections import defaultdict
import json
import re
import sqlite3
import time

from . import public_suffix
from .ai_provider import _strict_pairs
from .evidence_storage import epoch
from .packet_qualification import QUALIFIED_RUN_SQL
from .retained_history import RetainedEvidenceReader
from .security_patterns import _connection_identity
from .validation import parse_dns_name, parse_ip

HOUR = 3600
MAX_BYTES = 384 * 1024
REF = re.compile(r'[a-f0-9]{32}:[1-9][0-9]{0,18}')
SOURCES = {'suricata-eve', 'zeek-conn', 'zeek-sample'}
LIMITS = {'flows': 512, 'packets': 128, 'sensor_logs': 128}
SESSION_PRODUCER = 'Zeek 8.0.10, unqualified producer (#445)'
# Reuse the retained reader's packet qualification. Never project arbitrary
# event or finding content. Only flagged DNS observations can be counted.
_NAMES = """
SELECT d.id, e.observed_at, e.src_ip, d.rule_id, d.evidence_json
FROM detections d JOIN events e ON e.id=d.event_id
JOIN ingestion_run_events l ON e.id=l.event_id
JOIN ingestion_runs r ON r.id=l.run_id
WHERE """ + QUALIFIED_RUN_SQL + """
 AND d.rule_id IN ('IOC_MATCH','DGA_DOMAIN')
 AND length(CAST(d.evidence_json AS BLOB)) <= 32768
 AND length(CAST(e.src_ip AS BLOB)) <= 45 AND length(CAST(e.observed_at AS BLOB)) <= 40
ORDER BY d.id DESC LIMIT ?"""
_FLOWS = """
SELECT id, observed_at, source, data FROM records
WHERE length(CAST(data AS BLOB))<=32768 AND length(CAST(source AS BLOB))<=40
 AND length(CAST(observed_at AS BLOB))<=40
ORDER BY id DESC LIMIT ?"""


_QUERIES = {
    'flows': _FLOWS,
    'packets': _NAMES,
    'sensor_logs': _FLOWS.replace('WHERE length', "WHERE source='zeek-session' AND length", 1),
}


def _read(evidence, start, end, gaps):
    """Tail only current, non-replaced segments. Limits count candidates."""
    reader = RetainedEvidenceReader(evidence)
    sources, warnings = reader._sources(start, end, categories=set(LIMITS) | {'packet_rollups'},
                                        watermarks=False)
    if warnings:
        gaps.add('Some retained segments have gaps or need review.')
    if any(e['category'] == 'packet_rollups' for e, _ in sources):
        gaps.add('Compact summaries cannot supply individual name records.')
    deadline = time.monotonic() + 2
    for category, limit in LIMITS.items():
        remaining = limit
        entries = [e for e, _ in sources if e['category'] == category]
        entries.sort(key=lambda e: (e.get('last_at') or e['created_at'], e['id']), reverse=True)
        segment_limit = 32 if category == 'flows' else 8
        if len(entries) > segment_limit:
            gaps.add('Only recent segments were read.')
        for entry in entries[:segment_limit]:
            if time.monotonic() > deadline or not remaining:
                gaps.add('The bounded history read stopped early.')
                break
            try:
                with evidence.lock, evidence._db(entry) as db:
                    db.set_progress_handler(lambda: int(time.monotonic() > deadline), 1000)
                    rows = db.execute(_QUERIES[category], (remaining+1,)).fetchall()
                if len(rows) > remaining:
                    gaps.add('The most recent candidate page is limited.')
                for row in rows[:remaining]:
                    remaining -= 1
                    yield category, entry['id'], dict(row)
            except (OSError, sqlite3.Error, ValueError):
                gaps.add('A segment was unavailable.')


def _name(row):
    data = json.loads(row['evidence_json'], object_pairs_hook=_strict_pairs)
    if type(data) is not dict:
        raise ValueError
    if row['rule_id'] == 'DGA_DOMAIN' and data.get('name_source') == 'dns_query':
        name = data['domain']
    elif row['rule_id'] == 'IOC_MATCH' and data.get('matched_direction') == 'dns_query':
        name = data['matched_domain']
    else:
        return None
    name = parse_dns_name(name)
    parent = public_suffix.registrable_domain(name)
    if not parent:
        raise ValueError
    return dict(src=parse_ip(row['src_ip']), name=name, domain=parent)


def _session(row, stamp, ref, seen):
    # Explicit sessions can overlap primary sensors. Never submit them to
    # primary flow accounting, baselines, timing checks or package matching.
    data = json.loads(row['data'], object_pairs_hook=_strict_pairs)
    if (row['source'] != 'zeek-session' or type(data) is not dict
            or set(data) != {'kind', 'fields', 'interface', 'session', 'producer'}
            or data['producer'] != SESSION_PRODUCER
            or not re.fullmatch('[a-f0-9]{32}', data['session'])
            or not re.fullmatch('[A-Za-z0-9_.:@-]{1,15}', data['interface'])):
        raise ValueError
    if data['kind'] != 'conn':
        return None
    f = data['fields']
    if (type(f) is not dict or f['completed'] is not False or f['byte_basis'] != 'ip_bytes'
            or not re.fullmatch('[A-Za-z0-9]{1,64}', f['source_id'])
            or epoch(f['first_seen']) != stamp or not stamp <= epoch(f['last_seen']) <= stamp + 900):
        raise ValueError
    key, signature, _ = _connection_identity(dict(row, id=ref, data=dict(f, interface=data['interface'])))
    identity = data['session'], key[3]
    if identity in seen:
        raise ValueError
    seen.add(identity)
    src, dst, _, port, protocol = signature
    if protocol not in {'TCP', 'UDP'} or port is None:
        return None
    return dict(at=int(stamp), ref=ref, src=src, dst=dst, port=port, protocol=protocol,
                interface=key[1], producer=SESSION_PRODUCER)


def _project(records, start, end, geography, gaps, *, sessions=None):
    names, latest, conflicts = [], {}, set()
    seen_sessions = set()
    for category, segment, row in records:
        try:
            stamp = epoch(row['observed_at'])
            if not start <= stamp < end:
                continue
            ref = f"{segment}:{row['id']}"
            if not REF.fullmatch(ref):
                raise ValueError
            if category == 'sensor_logs':
                value = _session(row, stamp, ref, seen_sessions)
                if value and sessions is not None:
                    sessions.append(value)
                continue
            if category == 'packets':
                value = _name(row)
                if value:
                    names.append(dict(value, at=int(stamp), ref=ref))
                continue
            data = json.loads(row['data'], object_pairs_hook=_strict_pairs)
            if type(data) is not dict or row['source'] not in SOURCES:
                raise ValueError
            key, signature, order = _connection_identity(dict(row, id=ref, data=data))
            src, dst, _, port, protocol = signature
            first = key[-1]
            if first.timestamp() > stamp:
                raise ValueError
            if key in latest and latest[key][0] != signature:
                conflicts.add(key)
                continue
            if key in latest and order <= latest[key][1]:
                continue
            service = data.get('app_proto')
            if service is not None and (type(service) is not str or not re.fullmatch(r'[a-zA-Z0-9.+_/-]{1,64}', service)):
                service = None
                gaps.add('An unsupported service label was omitted.')
            country = None
            if geography is not None:
                location = geography.lookup(dst)
                if location and re.fullmatch('[A-Z]{2}', location.get('country') or ''):
                    country = location['country']
            # Group labels stay distinct (including an unreported producer).
            details = dict(at=int(stamp), ref=ref, src=src, dst=dst, port=port, protocol=protocol,
                           first=first.isoformat(timespec='microseconds'), source=key[0],
                           interface=key[1], producer=key[2], service=service, country=country)
            latest[key] = signature, order, details
        except (TypeError, KeyError, OSError, ValueError, OverflowError, RecursionError):
            gaps.add('Invalid or unsupported metadata was withheld.')
    if conflicts:
        gaps.add('Conflicting connection identities were excluded.')
    flows = [value[2] for key, value in latest.items() if key not in conflicts]
    return flows, names


def _learning(provider, start, end, gaps):
    """Return counts for a single compatible group and previously admitted changes."""
    counts, changes = defaultdict(dict), []
    with provider.lock:
        ids = provider._source_ids()
        if provider.error or provider.gaps:
            gaps.add('Learning reported missing evidence.')
        if not provider.settings['enabled']:
            gaps.add('Learning is paused. Saved comparisons only.')
        if len(provider.baselines) > 24000:
            gaps.add('Too many baseline groups to select a comparison.')
            return None, []
        for row in provider.baselines.values():
            hour, key = row['start'], tuple(row['key'])
            if (len(key) not in {4, 5} or key[3] not in {'packet', 'flow'} or
                    hour % HOUR or not start <= hour <= end-HOUR or row['end'] != hour+HOUR
                    or not provider._valid(row, ids) or type(row['count']) is not int
                    or not 0 < row['count'] < 2**53):
                continue
            if (not re.fullmatch('[0-9a-f]{32}', row['id']) or parse_ip(key[0]) != key[0]
                    or any(type(field) is not str or not field.isprintable()
                           or not 1 <= len(field) <= 128 for field in key)
                    or key[2] not in SOURCES | {'accepted packet metadata'}):
                gaps.add('Unsupported baseline labels were excluded.')
                continue
            group = counts[key]
            value = (row['count'], row['eligible'] is True, row['id'])
            group[hour] = value if group.get(hour, value) == value else None
        if len(provider.reviews) > 24000:
            raise ValueError('Too many saved comparisons.')
        for item in provider.reviews.values():
            rule = item.get('rule')
            if rule not in {'NEW_DESTINATION_PORT', 'SERVICE_SHIFT', 'PROTOCOL_SHIFT', 'INVENTORY_CHANGE'}:
                continue
            at = int(epoch(item['end']))
            if not start < at <= end or not provider._valid(item, ids):
                continue
            facts = item['facts']
            eligible = facts.get('eligible_hours')
            if rule == 'INVENTORY_CHANGE':
                if facts.get('change') != 'Newly observed device':
                    continue
                label = 'Inventory addition'
                eligible = None
            elif type(eligible) is not int or not 24 <= eligible <= 168:
                continue
            elif rule == 'NEW_DESTINATION_PORT':
                if facts.get('protocol') not in {'TCP', 'UDP'} or type(facts.get('port')) is not int or not 0 <= facts['port'] <= 65535:
                    continue
                label = f"New {facts['protocol']} port {facts['port']}"
            else:
                if not re.fullmatch(r'[a-zA-Z0-9.+_/-]{1,64}', facts.get('label', '')):
                    continue
                label = f"{facts['label']} share changed"
            refs = [r for r in item['evidence_refs'][:24] if REF.fullmatch(r) and r.split(':')[0] in ids]
            if refs:
                changes.append(dict(at=at-1, label=label, src=parse_ip(item['device']),
                                    hours=eligible, ref=refs[0], since=int(epoch(item['source_start']))))
        if len(changes) > 64:
            gaps.add('Only the latest 64 saved changes are shown.')
        changes.sort(key=lambda x: (-x['at'], x['ref']))
    if not counts:
        return None, changes[:64]
    # Choose one group for the full seven-day frame. Never add unrelated
    # interfaces, sensors or incompatible packet and flow units together.
    key = max(counts, key=lambda k: (sum(bool(v and v[1]) for v in counts[k].values()), k))
    samples = []
    for hour, pair in sorted(counts[key].items()):
        if pair is None:
            gaps.add('A conflicting baseline hour was excluded.')
            continue
        samples.append(dict(at=int(hour), count=pair[0], eligible=pair[1], ref=pair[2]))
    return dict(scope=list(key), samples=samples), changes[:64]


def snapshot(provider):
    """Fixed seven-day projection. No caller-selected path, filter, or write."""
    end = int(provider.clock())
    start = (end // HOUR - 167) * HOUR
    gaps = set()
    retained_start = max(start, end - provider.evidence.retention_days*86400)
    if retained_start > start:
        gaps.add('Retention covers only part of this window.')
    readings = _read(provider.evidence, retained_start, end, gaps)
    sessions = []
    flows, names = _project(readings, retained_start, end,
                            getattr(provider.configuration, 'geography', None), gaps, sessions=sessions)
    group, changes = _learning(provider, start, end, gaps)
    with provider.evidence.lock:
        ids = {entry['id'] for entry in provider.evidence._catalog['entries'] if entry['state'] in {'open', 'closed'}}
        if any(row['ref'].split(':')[0] not in ids for row in flows + names + sessions):
            raise ValueError('Source retired during read.')
    result = dict(schema='megalodon-stories-v1', start=start, end=end, gaps=sorted(gaps),
                  flows=flows, names=names, group=group, changes=changes, sessions=sessions)
    if len(json.dumps(result, allow_nan=False).encode()) > MAX_BYTES:
        raise ValueError('Story response exceeded its bound.')
    return result
