"""Feed-indicator matches as a MISP sightings file, for the operator's own MISP.

When traffic matches an indicator that came from a threat feed (an
``IOC_MATCH`` finding whose label starts ``feed:``), the feed's owner learns
the indicator is still live only if someone reports a sighting back.
`megalodon misp sightings OUT` reads the newest stored ``IOC_MATCH`` findings
(read-only) and writes one JSON file, ``{"requests": [...]}``, where each
entry is one body MISP's ``/sightings/add`` API takes as it is:
``{"value", "timestamp", "type": "0", "source"}``. That API reads one sighting
request per call, and ``timestamp`` keeps the time of the match (without it,
MISP would record the sighting as seen now). Nothing is sent: the operator
posts each entry to their own MISP (PyMISP, curl) or reads them.

What goes in: the indicator value as the feed wrote it (an address, network or
domain; for a ``flow:`` indicator from an ``ip-port`` object, its address), so
MISP attaches the sighting to the attribute that holds it, with
the time of the match, type 0 ("seen"), and a source name. One sighting per
stored finding: the detector's cooldown already keeps repeats down.

What stays out: matches on the operator's own watchlist (unless
``--include-watchlist``), findings from the bundled sample source, non-public
indicators, and everything else about the match (addresses on this network,
direction, messages).

The idea comes from MISP's sightings, which let a feed's consumers report
back what they saw; no MISP code is used.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from datetime import datetime, timezone
import ipaddress
import json
import os
import re
from typing import Any

from .siem_export import write_new_file
from .validation import ValidationError, parse_dns_name

SCHEMA = 'megalodon-misp-sightings-v1'
MAX_SIGHTINGS = 2000
MAX_OUTPUT_BYTES = 4 * 1024 * 1024
_SOURCE = re.compile(r'[A-Za-z0-9][A-Za-z0-9 ._:-]{0,63}')


class MispSightingsError(ValueError):
    pass


def _time(value: object) -> datetime | None:
    if not isinstance(value, str) or len(value) > 64:
        return None
    try:
        moment = datetime.fromisoformat(value.replace('Z', '+00:00'))
    except ValueError:
        return None
    return moment.astimezone(timezone.utc) if moment.tzinfo else None


def _public_indicator(value: object) -> str | None:
    """The indicator if it is a public address, a public network or a domain name; else None."""
    if not isinstance(value, str) or not 0 < len(value) <= 253:
        return None
    if value.startswith('flow:'):
        # A flow: indicator came from an ip-port object; MISP holds its address as the ip-dst attribute.
        value = value[5:].split(',', 1)[0]
    try:
        network = ipaddress.ip_network(value, strict=False)
    except ValueError:
        try:
            return parse_dns_name(value)
        except ValidationError:
            return None
    address = network.network_address
    address = getattr(address, 'ipv4_mapped', None) or address
    if not address.is_global or address.is_multicast:
        return None
    return str(network.network_address) if network.num_addresses == 1 else str(network)


def _evidence(row: Mapping[str, Any]) -> Mapping:
    evidence = row.get('evidence', row.get('evidence_json'))
    if isinstance(evidence, str):
        try:
            evidence = json.loads(evidence)
        except (ValueError, RecursionError):
            return {}
    return evidence if isinstance(evidence, Mapping) else {}


def build_sightings(findings: Iterable[Mapping[str, Any]], *, source: str = 'MEGALODON',
                    include_watchlist: bool = False) -> tuple[dict, dict]:
    """(sightings document, summary) from stored detection rows."""
    if not isinstance(source, str) or not _SOURCE.fullmatch(source):
        raise MispSightingsError('The source name must be 1 to 64 letters, digits, spaces or ._:-')
    summary = dict(schema=SCHEMA, findings_read=0, sightings=0, skipped_invalid=0, watchlist_left_out=0,
                   sample_left_out=0, non_public_left_out=0, over_limit=0, feeds={}, network_delivery=False)
    sightings = []
    seen = set()
    for row in findings:
        summary['findings_read'] += 1
        if not isinstance(row, Mapping) or row.get('rule_id') != 'IOC_MATCH':
            summary['skipped_invalid'] += 1
            continue
        moment, evidence = _time(row.get('detected_at')), _evidence(row)
        label = evidence.get('indicator_label')
        label = label if isinstance(label, str) else ''
        if moment is None or 'indicator' not in evidence:
            summary['skipped_invalid'] += 1
            continue
        if row.get('source_kind') == 'sample':
            summary['sample_left_out'] += 1
            continue
        feed = label.split()[0][5:] if label.startswith('feed:') else None
        if feed is None and not include_watchlist:
            summary['watchlist_left_out'] += 1
            continue
        value = _public_indicator(evidence['indicator'])
        if value is None:
            summary['non_public_left_out'] += 1
            continue
        stamp = str(int(moment.timestamp()))
        if (value, stamp) in seen:
            continue
        if len(sightings) >= MAX_SIGHTINGS:
            summary['over_limit'] += 1
            continue
        seen.add((value, stamp))
        sightings.append(dict(value=value, type='0', timestamp=stamp, source=source))
        name = feed or 'watchlist'
        summary['feeds'][name] = summary['feeds'].get(name, 0) + 1
    sightings.sort(key=lambda item: (int(item['timestamp']), item['value']))
    summary['sightings'] = len(sightings)
    summary['feeds'] = dict(sorted(summary['feeds'].items()))
    return {'requests': sightings}, summary


def write_sightings(document: Mapping[str, Any], destination: str | os.PathLike[str]) -> int:
    payload = (json.dumps(document, indent=2, sort_keys=True) + '\n').encode()
    if len(payload) > MAX_OUTPUT_BYTES:
        raise MispSightingsError('The sightings file exceeds the 4 MiB limit')
    write_new_file(payload, destination)
    return len(payload)
