"""A check of a MISP event file before it is shared with another organisation.

`megalodon misp share-check EVENT.json` reads one MISP core-format event
(``{"Event": {...}}``), such as the file `megalodon misp export` writes, and
says whether it is fit to pass to a partner instance or a sharing group. It
refuses an event:

* without a TLP tag, or whose TLP is not allowed (by default ``tlp:red`` and
  ``tlp:amber+strict`` are refused: they say "do not pass this on" and "this
  organisation only");
* with an attribute or object attribute whose own TLP tag is not allowed;
* tagged as an exercise (``exercise:*``), unless ``--allow-exercise``: lab
  data presented to a partner as real activity misleads them;
* naming a private, loopback, link-local or other non-public address in an
  address attribute (``ip-src``, ``ip-dst``, ``domain|ip``, ``ip-dst|port``...),
  which describes your own network rather than an adversary's;
* with a tag, attribute type, attribute category or distribution level the
  rules file blocks.

Nothing is sent anywhere and the file is never changed. The report names
attributes by uuid, type and reason, never by value, so it can be pasted into
a ticket. The rules are a small JSON file: ``allowed_tlp``, ``blocked_tags``
(``*`` at the end matches a prefix), ``blocked_attribute_types``,
``blocked_attribute_categories`` and ``blocked_distribution_levels``.

The idea comes from MISP's misp-guard, which filters what one MISP instance
pushes to another; no misp-guard code is used.
"""
from __future__ import annotations

from collections.abc import Mapping
import ipaddress
import json
import os
from pathlib import Path
from typing import Any

SCHEMA = 'megalodon-misp-share-check-v1'
MAX_EVENT_BYTES = 64 * 1024 * 1024
MAX_RULES_BYTES = 1024 * 1024
MAX_ATTRIBUTES = 200_000
MAX_REASONS_SHOWN = 50
TLP_LEVELS = ('clear', 'white', 'green', 'amber', 'amber+strict', 'red')
DEFAULT_RULES = dict(allowed_tlp=['clear', 'white', 'green', 'amber'], blocked_tags=[],
                     blocked_attribute_types=[], blocked_attribute_categories=[], blocked_distribution_levels=[])
DISTRIBUTION = {'0': 'your organisation only', '1': 'this community only', '2': 'connected communities',
                '3': 'all communities', '4': 'a sharing group', '5': 'inherit event'}
# Attribute types whose value holds an address, and which part of a composite value ("a|b") is the address.
ADDRESS_PARTS = {'ip-src': (0,), 'ip-dst': (0,), 'ip-src|port': (0,), 'ip-dst|port': (0,),
                 'domain|ip': (1,)}


class ShareGuardError(ValueError):
    pass


def _rules(given: Mapping[str, Any] | None) -> dict:
    rules = {key: list(value) for key, value in DEFAULT_RULES.items()}
    if given is None:
        return rules
    if not isinstance(given, Mapping):
        raise ShareGuardError('The rules file must hold a JSON object')
    for key, value in given.items():
        if key not in DEFAULT_RULES:
            raise ShareGuardError(f'Unknown rule {key!r}; known rules: ' + ', '.join(sorted(DEFAULT_RULES)))
        if not isinstance(value, list) or not all(isinstance(item, str) and 0 < len(item) <= 256 for item in value):
            raise ShareGuardError(f'Rule {key!r} must be a list of short strings')
        rules[key] = [item.lower() if key in ('allowed_tlp', 'blocked_tags') else item for item in value]
    unknown = [level for level in rules['allowed_tlp'] if level not in TLP_LEVELS]
    if unknown:
        raise ShareGuardError('allowed_tlp may only name ' + ', '.join(TLP_LEVELS))
    return rules


def load_rules(path: str | os.PathLike[str] | None) -> dict:
    if path is None:
        return _rules(None)
    data = _read(path, MAX_RULES_BYTES, 'rules file')
    return _rules(_json(data, 'rules file'))


def _read(path, limit, what) -> bytes:
    with open(path, 'rb') as handle:
        data = handle.read(limit + 1)
    if len(data) > limit:
        raise ShareGuardError(f'The {what} is larger than {limit // (1024 * 1024)} MiB')
    return data


def _no_constant(name):
    raise ValueError(f'{name} is not JSON')


def _json(data: bytes, what: str):
    def pairs(items):
        seen = {}
        for key, value in items:
            if key in seen:
                raise ShareGuardError(f'The {what} repeats the key {key!r}')
            seen[key] = value
        return seen
    try:
        return json.loads(data.decode('utf-8-sig'), object_pairs_hook=pairs, parse_constant=_no_constant)
    except ShareGuardError:
        raise
    except (ValueError, RecursionError) as error:
        raise ShareGuardError(f'The {what} is not JSON') from error


def _tags(holder: Mapping) -> list[str]:
    tags = holder.get('Tag', [])
    if tags is None:
        return []
    if not isinstance(tags, list):
        raise ShareGuardError('A Tag list is malformed')
    names = []
    for tag in tags:
        name = tag.get('name') if isinstance(tag, Mapping) else None
        if not isinstance(name, str) or not 0 < len(name) <= 1024:
            raise ShareGuardError('A tag has no name')
        names.append(name.strip().lower())
    return names


def _tlp(names: list[str]) -> list[str]:
    return [name.split(':', 1)[1].strip().strip('"') for name in names if name.startswith('tlp:')]


def _blocked(name: str, patterns: list[str]) -> bool:
    return any(name.startswith(p[:-1]) if p.endswith('*') else name == p for p in patterns)


def _non_public(kind: str, value: object) -> bool:
    parts = ADDRESS_PARTS.get(kind)
    if not parts or not isinstance(value, str) or len(value) > 512:
        return False
    pieces = value.split('|')
    for index in parts:
        if index >= len(pieces):
            continue
        text = pieces[index].strip()
        if '/' in text:
            try:
                network = ipaddress.ip_network(text, strict=False)
            except ValueError:
                continue
            address = network.network_address
        else:
            try:
                address = ipaddress.ip_address(text.strip('[]'))
            except ValueError:
                continue
        address = getattr(address, 'ipv4_mapped', None) or address
        if not address.is_global or address.is_multicast:
            return True
    return False


def check(document: object, rules: Mapping[str, Any] | None = None, *, allow_exercise: bool = False) -> dict:
    """{schema, share, reasons, ...} for one parsed MISP event document."""
    rules = _rules(rules)
    event = document.get('Event') if isinstance(document, Mapping) else None
    if not isinstance(event, Mapping):
        raise ShareGuardError('The file is not a MISP event: it has no "Event" object')
    reasons: list[dict] = []
    counts: dict[str, int] = {}

    def refuse(code: str, text: str, where: dict | None = None):
        counts[code] = counts.get(code, 0) + 1
        if len(reasons) < MAX_REASONS_SHOWN:
            reasons.append(dict(code=code, reason=text, **(where or {})))

    event_tags = _tags(event)
    levels = _tlp(event_tags)
    if not levels:
        refuse('NO_TLP', 'the event has no TLP tag, so a receiver cannot tell how far it may go')
    for level in levels:
        if level not in rules['allowed_tlp']:
            refuse('TLP_NOT_ALLOWED', f'the event is tlp:{level}')
    for name in event_tags:
        if name.startswith('exercise:') and not allow_exercise:
            refuse('EXERCISE', 'the event is tagged as an exercise; it would read as real activity')
        elif _blocked(name, rules['blocked_tags']):
            refuse('BLOCKED_TAG', f'the event carries the blocked tag {name}')
    distribution = str(event.get('distribution', ''))
    if distribution in rules['blocked_distribution_levels']:
        refuse('BLOCKED_DISTRIBUTION', f'the event distribution is {DISTRIBUTION.get(distribution, distribution)}')
    attributes = event.get('Attribute', [])
    objects = event.get('Object', [])
    if not isinstance(attributes, list) or not isinstance(objects, list):
        raise ShareGuardError('The event\'s Attribute or Object list is malformed')
    pairs: list[tuple[Mapping, str | None]] = [(item, None) for item in attributes]
    for item in objects:
        if not isinstance(item, Mapping) or not isinstance(item.get('Attribute', []), list):
            raise ShareGuardError('An object is malformed')
        name = item.get('name') if isinstance(item.get('name'), str) else None
        pairs += [(attribute, name) for attribute in item.get('Attribute', [])]
    if len(pairs) > MAX_ATTRIBUTES:
        raise ShareGuardError(f'The event holds more than {MAX_ATTRIBUTES} attributes')
    for attribute, object_name in pairs:
        if not isinstance(attribute, Mapping):
            raise ShareGuardError('An attribute is malformed')
        kind, category = attribute.get('type'), attribute.get('category')
        uid = attribute.get('uuid') if isinstance(attribute.get('uuid'), str) and len(attribute['uuid']) <= 64 else None
        where = dict(attribute=uid, type=kind if isinstance(kind, str) and len(kind) <= 64 else None)
        if object_name:
            where['object'] = object_name[:64]
        if isinstance(kind, str) and kind in rules['blocked_attribute_types']:
            refuse('BLOCKED_TYPE', f'attribute type {kind} is blocked', where)
        if isinstance(category, str) and category in rules['blocked_attribute_categories']:
            refuse('BLOCKED_CATEGORY', f'attribute category {category[:64]} is blocked', where)
        if isinstance(kind, str) and _non_public(kind, attribute.get('value')):
            refuse('NON_PUBLIC_ADDRESS', 'the value is a private, loopback or other non-public address', where)
        own = _tags(attribute)
        for level in _tlp(own):
            if level not in rules['allowed_tlp']:
                refuse('TLP_NOT_ALLOWED', f'the attribute is tlp:{level}', where)
        for name in own:
            if not name.startswith('tlp:') and _blocked(name, rules['blocked_tags']):
                refuse('BLOCKED_TAG', f'the attribute carries the blocked tag {name}', where)
        level = str(attribute.get('distribution', ''))
        if level in rules['blocked_distribution_levels']:
            refuse('BLOCKED_DISTRIBUTION', f'the attribute distribution is {DISTRIBUTION.get(level, level)}', where)
    notes = []
    if distribution == '0':
        notes.append('The event distribution is "your organisation only": MISP will not push it to another '
                     'instance until you change that.')
    if event.get('published') is False:
        notes.append('The event is not published.')
    return dict(schema=SCHEMA, share=not counts, refusals=dict(sorted(counts.items())), reasons=reasons,
                reasons_left_out=max(0, sum(counts.values()) - len(reasons)), attributes=len(pairs),
                tlp=levels, notes=notes, rules=rules, network_delivery=False)


def check_file(path: str | os.PathLike[str], rules: Mapping[str, Any] | None = None, *,
               allow_exercise: bool = False) -> dict:
    result = check(_json(_read(path, MAX_EVENT_BYTES, 'event file'), 'event file'), rules,
                   allow_exercise=allow_exercise)
    result['file'] = str(Path(path))
    return result
