"""Stored findings as one MISP event file, for an operator's own MISP instance.

`megalodon misp export OUT` reads the newest stored detections (read-only) and
writes one MISP core-format event (``{"Event": {...}}``) to a brand-new private
local file. Nothing is sent anywhere: the operator imports the file into their
own MISP through its "Import from MISP JSON" page or API.

What goes in:

* one attribute per distinct public address (``ip-src`` / ``ip-dst``) and per
  domain a rule recorded (``domain``), with first and last time seen and the
  rules and severities that named it in the comment;
* every attribute has ``to_ids`` false: a MEGALODON finding is unverified, so
  nothing is offered to an IDS export or a blocklist;
* event tags from MISP's own taxonomies (CC0): ``tlp:<level>`` (default amber)
  and, for synthetic data, ``exercise:generic``. Findings from the bundled
  sample source are always tagged as an exercise; ``--exercise`` tags the whole
  event, for lab or replayed data;
* the event is unpublished, distribution "Your organisation only", analysis
  "Initial", and its threat level follows the highest finding severity.

What stays out: private, loopback, link-local and other non-public addresses
(unless ``--include-internal``), messages, evidence details, payloads and any
host name of this machine. The summary printed after the write says how many
findings were read and how many values were left out and why.

The idea comes from MISP's event format and its Dec 2026 ``exercise`` taxonomy
update; no MISP code is used.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from datetime import datetime, timezone
import ipaddress
import json
import os
import re
from typing import Any
import uuid

from .siem_export import write_new_file
from .validation import ValidationError, is_public_address, parse_dns_name, reached_ipv4

SCHEMA = 'megalodon-misp-export-v1'
NAMESPACE = uuid.UUID('9b0b8d5e-61a3-5a59-9a0e-6d8f3c3f2a51')
TLP = ('clear', 'green', 'amber', 'amber+strict', 'red')
MAX_ATTRIBUTES = 2000
MAX_RULES_PER_VALUE = 6
MAX_OUTPUT_BYTES = 8 * 1024 * 1024
THREAT_LEVEL = {'CRITICAL': '1', 'HIGH': '1', 'MEDIUM': '2', 'LOW': '3'}
SEVERITY_ORDER = ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')
DOMAIN_KEYS = ('domain', 'indicator', 'registrable_domain')
# Evidence keys that name a domain only for some rules: elsewhere they name a service such as "ssh".
RULE_DOMAIN_KEYS = {'OAST_CALLBACK': ('service',)}
_RULE = re.compile(r'[A-Z][A-Z0-9_]{1,63}')


class MispExportError(ValueError):
    pass


def _time(value: object) -> datetime | None:
    if isinstance(value, datetime):
        moment = value
    elif isinstance(value, str) and len(value) <= 40:
        try:
            moment = datetime.fromisoformat(value.replace('Z', '+00:00'))
        except ValueError:
            return None
    else:
        return None
    if moment.tzinfo is None:
        return None
    return moment.astimezone(timezone.utc)


def _iso(moment: datetime) -> str:
    return moment.strftime('%Y-%m-%dT%H:%M:%S.%f')[:-3] + 'Z'


def _public(value: object) -> str | None:
    """The canonical address if it is a public unicast one, else None. An IPv6 address that stands for an IPv4 host
    (IPv4-mapped, or NAT64's 64:ff9b::/96) is given as that host, the address a partner would see."""
    if not isinstance(value, str) or len(value) > 64:
        return None
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return None
    return str(reached_ipv4(address) or address) if is_public_address(address) else None


def _address(value: object) -> str | None:
    if not isinstance(value, str) or len(value) > 64:
        return None
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return None
    return str(reached_ipv4(address) or address)


def _domains(evidence: object, rule: str = '') -> list[str]:
    if isinstance(evidence, str):
        if len(evidence) > 32768:
            return []
        try:
            evidence = json.loads(evidence)
        except (ValueError, RecursionError):
            return []
    if not isinstance(evidence, Mapping):
        return []
    found = []
    for key in DOMAIN_KEYS + RULE_DOMAIN_KEYS.get(rule, ()):
        value = evidence.get(key)
        if isinstance(value, str) and '.' in value and _address(value) is None:
            try:
                name = parse_dns_name(value.rstrip('.'))
            except (ValidationError, ValueError, TypeError):
                continue
            if name and name not in found:
                found.append(name)
    return found


def build_event(findings: Iterable[Mapping[str, Any]], *, now: datetime, info: str | None = None,
                tlp: str = 'amber', exercise: bool = False, include_internal: bool = False,
                event_uuid: str | None = None) -> tuple[dict, dict]:
    """(MISP event document, summary) from detection rows (detected_at, rule_id, severity, src_ip, dst_ip,
    evidence or evidence_json, source_kind)."""
    if tlp not in TLP:
        raise MispExportError('TLP must be one of ' + ', '.join(TLP))
    now = _time(now)
    if now is None:
        raise MispExportError('A timezone-aware export time is required')
    info = 'MEGALODON findings export' if info is None else info
    if not isinstance(info, str) or not 1 <= len(info) <= 256 or not info.isprintable():
        raise MispExportError('Event info must be 1 to 256 printable characters')
    event_id = str(uuid.UUID(event_uuid)) if event_uuid else str(uuid.uuid4())
    values: dict[tuple[str, str], dict] = {}
    summary = dict(schema=SCHEMA, findings_read=0, findings_used=0, skipped_invalid=0, internal_left_out=0,
                   attributes=0, attributes_left_out=0, sample_findings=0, exercise=bool(exercise), tlp=tlp,
                   to_ids=False, network_delivery=False)
    worst = None
    for row in findings:
        summary['findings_read'] += 1
        if not isinstance(row, Mapping):
            summary['skipped_invalid'] += 1
            continue
        rule, severity, seen = row.get('rule_id'), str(row.get('severity', '')).upper(), _time(row.get('detected_at'))
        if not isinstance(rule, str) or not _RULE.fullmatch(rule) or severity not in THREAT_LEVEL or seen is None:
            summary['skipped_invalid'] += 1
            continue
        if row.get('source_kind') == 'sample':
            summary['sample_findings'] += 1
        used = False
        candidates = []
        for kind, key in (('ip-src', 'src_ip'), ('ip-dst', 'dst_ip')):
            raw = _address(row.get(key))
            if raw is None:
                continue
            if _public(raw) is None and not include_internal:
                summary['internal_left_out'] += 1
                continue
            candidates.append((kind, raw))
        evidence = row.get('evidence', row.get('evidence_json'))
        candidates += [('domain', name) for name in _domains(evidence, rule)]
        for kind, value in candidates:
            key = (kind, value)
            entry = values.get(key)
            if entry is None:
                if len(values) >= MAX_ATTRIBUTES:
                    summary['attributes_left_out'] += 1
                    continue
                entry = values[key] = dict(first=seen, last=seen, rules={})
            entry['first'], entry['last'] = min(entry['first'], seen), max(entry['last'], seen)
            previous = entry['rules'].get(rule)
            if previous is None or SEVERITY_ORDER.index(severity) < SEVERITY_ORDER.index(previous):
                entry['rules'][rule] = severity
            used = True
        if used:
            summary['findings_used'] += 1
            if worst is None or SEVERITY_ORDER.index(severity) < SEVERITY_ORDER.index(worst):
                worst = severity
    exercise_tag = bool(exercise or summary['sample_findings'])
    summary['exercise'] = exercise_tag
    attributes = []
    stamp = str(int(now.timestamp()))
    for (kind, value), entry in sorted(values.items(), key=lambda item: (item[1]['first'], item[0])):
        rules = sorted(entry['rules'].items(), key=lambda pair: (SEVERITY_ORDER.index(pair[1]), pair[0]))
        named = ', '.join(f'{r} ({s})' for r, s in rules[:MAX_RULES_PER_VALUE])
        if len(rules) > MAX_RULES_PER_VALUE:
            named += f' and {len(rules) - MAX_RULES_PER_VALUE} more'
        attributes.append({
            'uuid': str(uuid.uuid5(NAMESPACE, f'{event_id}|{kind}|{value}')),
            'type': kind, 'category': 'Network activity', 'value': value, 'to_ids': False,
            'distribution': '5', 'timestamp': stamp,
            'first_seen': _iso(entry['first']), 'last_seen': _iso(entry['last']),
            'comment': f'MEGALODON finding, unverified: {named}',
        })
    summary['attributes'] = len(attributes)
    tags = [{'name': f'tlp:{tlp}'}]
    if exercise_tag:
        tags.append({'name': 'exercise:generic'})
    event = {'Event': {
        'uuid': event_id, 'info': info, 'date': now.date().isoformat(),
        'threat_level_id': THREAT_LEVEL.get(worst, '4'), 'analysis': '0', 'distribution': '0',
        'published': False, 'timestamp': stamp, 'Tag': tags, 'Attribute': attributes,
    }}
    return event, summary


def write_event(event: Mapping[str, Any], destination: str | os.PathLike[str]) -> int:
    """Write the event as one brand-new private JSON file; returns its size in bytes."""
    try:
        payload = (json.dumps(event, indent=2, sort_keys=True, ensure_ascii=False, allow_nan=False) + '\n').encode()
    except (TypeError, ValueError, RecursionError) as error:
        raise MispExportError('The event could not be encoded') from error
    if len(payload) > MAX_OUTPUT_BYTES:
        raise MispExportError('The event exceeds the 8 MiB file limit')
    write_new_file(payload, destination)
    return len(payload)
