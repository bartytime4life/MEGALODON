"""Reading a MISP feed (``format = "misp"``) into feed indicators, each with the time MISP last saw it.

A MISP feed is a folder of JSON files on a web server: ``manifest.json`` names every event by UUID, with its
timestamp, and each event is ``<uuid>.json``. MEGALODON reads the manifest, then the newest events it lists, and
keeps only attributes MISP marks for detection (``to_ids``) of the types a watchlist can hold: addresses,
domains, host names and JA3 fingerprints. Deleted attributes and events tagged ``exercise:*`` are left out.

Everything here is untrusted JSON: nothing in it is run, formatted as markup or used as a pattern. The download
itself is threat_feeds.fetch, with its HTTPS, redirect, size and token rules, once per file.
"""
from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timezone
import json
import uuid

from .validation import ValidationError, parse_ja3
from .watchlist import parse_domain, parse_flow, parse_indicator

MAX_EVENTS = 100                      # newest events read from one manifest
MAX_MANIFEST_EVENTS = 100_000
MAX_TOTAL_BYTES = 64 * 1024 * 1024    # all the event files of one refresh together
MAX_ATTRIBUTES = 200_000
ADDRESS_TYPES = frozenset({'ip-src', 'ip-dst'})
ADDRESS_PORT_TYPES = frozenset({'ip-src|port', 'ip-dst|port'})
NAME_TYPES = frozenset({'domain', 'hostname'})


class MispFeedError(ValueError):
    pass


def _stamp(value):
    """A MISP time (epoch seconds as text or number, or ISO 8601) as UTC 'YYYY-mm-ddTHH:MM:SSZ', or None."""
    try:
        if isinstance(value, bool):
            return None
        if isinstance(value, (int, float)) or (isinstance(value, str) and value.isascii() and value.isdigit()):
            seconds = int(value)
            if not 0 < seconds < 32503680000:
                return None
            moment = datetime.fromtimestamp(seconds, timezone.utc)
        elif isinstance(value, str) and 10 <= len(value) <= 40:
            moment = datetime.fromisoformat(value.replace('Z', '+00:00'))
            moment = moment.astimezone(timezone.utc) if moment.tzinfo else moment.replace(tzinfo=timezone.utc)
        else:
            return None
    except (ValueError, OverflowError, OSError):
        return None
    return moment.strftime('%Y-%m-%dT%H:%M:%SZ')


def _json(body, what):
    if body is None:
        raise MispFeedError(f'{what} is empty')
    try:
        return json.loads(body.decode('utf-8-sig'))
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise MispFeedError(f'{what} is not JSON') from None


def parse_manifest(body):
    """[(uuid, timestamp or None)], newest first, at most MAX_EVENTS; refuses what is not a MISP manifest."""
    manifest = _json(body, 'manifest.json')
    if type(manifest) is not dict or not manifest:
        raise MispFeedError('manifest.json is not a MISP feed manifest')
    if len(manifest) > MAX_MANIFEST_EVENTS:
        raise MispFeedError(f'manifest.json lists more than {MAX_MANIFEST_EVENTS} events')
    events = []
    for key, value in manifest.items():
        try:
            name = str(uuid.UUID(key))
        except (ValueError, AttributeError, TypeError):
            continue
        if name != key.lower() or type(value) is not dict:
            continue
        if _exercise(value.get('Tag')):
            continue
        events.append((name, _stamp(value.get('timestamp'))))
    if not events:
        raise MispFeedError('manifest.json names no usable event')
    events.sort(key=lambda item: (item[1] or '', item[0]), reverse=True)
    return events[:MAX_EVENTS]


def _exercise(tags):
    if type(tags) is not list:
        return False
    return any(type(t) is dict and isinstance(t.get('name'), str) and t['name'].lower().startswith('exercise:')
               for t in tags)


def _to_ids(attribute):
    value = attribute.get('to_ids')
    return value is True or value in (1, '1', 'true', 'True')


def _deleted(attribute):
    value = attribute.get('deleted')
    return value is True or value in (1, '1', 'true', 'True')


def _values(kind, value):
    """The watchlist indicators one attribute gives."""
    if kind in ADDRESS_TYPES:
        return [parse_indicator(value)]
    if kind in ADDRESS_PORT_TYPES:
        return [parse_indicator(value.split('|', 1)[0])]
    if kind in NAME_TYPES:
        return [parse_domain(value)]
    if kind == 'domain|ip':
        name, _, address = value.partition('|')
        return [parse_domain(name), parse_indicator(address)]
    if kind == 'ja3-fingerprint-md5':
        return [('ja3', parse_ja3(value))]
    if kind == 'flow':
        return [parse_flow(value)]
    return []


def _object_attributes(item):
    """An object's attributes. An ip-port object naming one destination address, one port and tcp or udp keeps
    them together as one `flow` attribute, as the object means: the address alone on any port is a wider claim."""
    members = [a for a in item['Attribute'] if type(a) is dict]
    if item.get('name') != 'ip-port':
        return members
    by_relation = {}
    for attribute in members:
        if not _deleted(attribute):
            relation = attribute.get('object_relation')
            if isinstance(relation, str):
                by_relation.setdefault(relation, []).append(attribute)
    addresses, ports, protocols = (by_relation.get(r, []) for r in ('ip-dst', 'dst-port', 'protocol'))
    if len(addresses) != 1 or len(ports) != 1 or len(protocols) != 1:
        return members
    address, port, protocol = addresses[0], ports[0], protocols[0]
    if not all(isinstance(a.get('value'), str) for a in (address, port, protocol)) or \
            protocol['value'].strip().lower() not in ('tcp', 'udp'):
        return members
    flow = dict(address, type='flow', value=','.join(a['value'].strip() for a in (address, port, protocol)))
    return [flow] + [a for a in members if a is not address]


def parse_event(body, key, when=None):
    """(indicators, {indicator key: last seen}, counts) from one event file. `key` gives an indicator's key."""
    document = _json(body, 'an event file')
    event = document.get('Event') if type(document) is dict else None
    if type(event) is not dict:
        raise MispFeedError('an event file has no Event')
    counts = dict(attributes=0, used=0, not_for_detection=0, unreadable=0, exercise=0)
    if _exercise(event.get('Tag')):
        counts['exercise'] = 1
        return [], {}, counts
    attributes = [a for a in event.get('Attribute') or [] if type(a) is dict] \
        if type(event.get('Attribute')) is list else []
    for item in event.get('Object') or [] if type(event.get('Object')) is list else []:
        if type(item) is dict and type(item.get('Attribute')) is list and not _deleted(item):
            attributes += _object_attributes(item)
    found, dates = [], {}
    event_time = _stamp(event.get('timestamp')) or when
    for attribute in attributes[:MAX_ATTRIBUTES]:
        counts['attributes'] += 1
        kind, value = attribute.get('type'), attribute.get('value')
        if not isinstance(kind, str) or not isinstance(value, str) or len(value) > 512 or _deleted(attribute):
            counts['unreadable'] += 1
            continue
        if not _to_ids(attribute):
            counts['not_for_detection'] += 1
            continue
        try:
            values = _values(kind, value.strip())
        except (ValidationError, ValueError, IndexError):
            counts['unreadable'] += 1
            continue
        if not values:
            counts['not_for_detection'] += 1
            continue
        seen = _stamp(attribute.get('last_seen')) or _stamp(attribute.get('timestamp')) or event_time
        for indicator in values:
            name = key(indicator)
            if name not in dates:
                found.append(indicator)
                dates[name] = seen
            elif seen and (dates[name] is None or seen > dates[name]):
                dates[name] = seen
        counts['used'] += 1
    return found, dates, counts


def fetch_feed(source, meta, fetcher, key):
    """(status, indicators, dates, report). status 304: the manifest is unchanged, nothing else read."""
    base = source.url.rstrip('/')
    status, body, etag, modified = fetcher(replace(source, url=f'{base}/manifest.json'), meta)
    if status == 304:
        return 304, None, None, dict(etag=etag, last_modified=modified)
    events = parse_manifest(body)
    found, dates, total = [], {}, 0
    counts = dict(events=0, attributes=0, used=0, not_for_detection=0, unreadable=0, exercise=0)
    for name, when in events:
        _, event_body, _, _ = fetcher(replace(source, url=f'{base}/{name}.json'), None)
        total += len(event_body or b'')
        if total > MAX_TOTAL_BYTES:
            raise MispFeedError('the events of this feed exceed 64 MiB together')
        indicators, seen, part = parse_event(event_body, key, when)
        counts['events'] += 1
        for field_name in ('attributes', 'used', 'not_for_detection', 'unreadable', 'exercise'):
            counts[field_name] += part[field_name]
        for indicator in indicators:
            name_key = key(indicator)
            if name_key not in dates:
                found.append(indicator)
                dates[name_key] = seen[name_key]
            elif seen[name_key] and (dates[name_key] is None or seen[name_key] > dates[name_key]):
                dates[name_key] = seen[name_key]
    return 200, found, dates, dict(etag=etag, last_modified=modified, body=body, misp=counts)
