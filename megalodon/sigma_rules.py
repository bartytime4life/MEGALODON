"""Offline translation of a small, closed subset of Sigma rules into review-only checks.

Sigma is a generic signature format for log events. MEGALODON reads only DNS
query and network-connection rules whose fields map onto packet metadata it
already records; every other construct is refused with a named reason, never
approximated. A rule is untrusted input: it is parsed without YAML aliases,
anchors or tags, within fixed size, count and nesting bounds, and nothing in it
is executed. A match is a reason to look at the traffic, not a detection: an
imported rule gets no alert, finding, containment or response authority.
"""
from __future__ import annotations

import ipaddress
import os
import re
import stat
from typing import Any, Iterable

from .models import PacketEvent

SCHEMA = 'megalodon-sigma-rule-v1'
MAX_RULE_BYTES = 64 * 1024
MAX_SELECTIONS = 16
MAX_FIELDS = 8
MAX_VALUES = 256
MAX_VALUE_CHARS = 253
MAX_CONDITION_TOKENS = 64
MAX_CONDITION_DEPTH = 8
MAX_YAML_TOKENS = 20000
MAX_YAML_DEPTH = 8
MAX_MATCHES = 64
LEVELS = ('informational', 'low', 'medium', 'high', 'critical')
# Category -> Sigma field -> (PacketEvent attribute, modifiers allowed besides plain equality).
FIELDS = {
    'dns': {'query': ('dns_query_name', ('contains', 'startswith', 'endswith'))},
    'network_connection': {'DestinationIp': ('dst_ip', ('cidr',)),
                           'DestinationPort': ('dst_port', ()),
                           'Protocol': ('protocol', ())},
}
# Sigma's documented rule attributes. Anything else is refused rather than ignored.
TOP_LEVEL = {'title', 'id', 'related', 'name', 'taxonomy', 'status', 'description', 'license', 'author',
             'references', 'date', 'modified', 'logsource', 'detection', 'fields', 'falsepositives',
             'level', 'tags', 'scope'}
_IDENTIFIER = re.compile(r'[A-Za-z_][A-Za-z0-9_]{0,63}')
_TOKEN = re.compile(r'\s*(\(|\)|[^\s()]+)')
_PORT = re.compile(r'[0-9]{1,5}')


class SigmaRefused(Exception):
    """A rule outside the supported subset; ``code`` is stable and ``reason`` explains it."""

    def __init__(self, code: str, reason: str):
        super().__init__(f'{code}: {reason}')
        self.code, self.reason = code, reason


def _shown(value: object) -> str:
    """A rule's own text, bounded and printable, for a refusal reason."""
    if type(value) is int and value.bit_length() > 64:
        # str() refuses an integer past 4300 digits, and none is worth showing.
        return '(a very large number)'
    text = ''.join(c if c.isprintable() else '?' for c in str(value))
    return text if len(text) <= 64 else text[:64] + '...'


def _document(raw: bytes) -> dict[str, Any]:
    if len(raw) > MAX_RULE_BYTES:
        raise SigmaRefused('RULE_TOO_LARGE', f'the rule is larger than {MAX_RULE_BYTES} bytes')
    try:
        text = raw.decode('utf-8')
    except UnicodeError:
        raise SigmaRefused('YAML_UNSUPPORTED', 'the rule is not UTF-8 text') from None
    try:
        import yaml
    except ImportError:
        raise SigmaRefused('DEPENDENCY_MISSING', 'reading Sigma rules needs PyYAML (the "knowledge" extra)') from None

    class Strict(yaml.SafeLoader):
        pass

    def mapping(loader, node):
        result = {}
        for key_node, value_node in node.value:
            key = loader.construct_object(key_node)
            if type(key) is not str or key in result or key == '<<':
                raise SigmaRefused('YAML_UNSUPPORTED', 'mapping keys must be unique strings without merge keys')
            result[key] = loader.construct_object(value_node, deep=True)
        return result

    Strict.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, mapping)
    try:
        # Aliases can be recursive or multiply work, and tags construct objects: refuse them before loading.
        depth = 0
        for count, token in enumerate(yaml.scan(text)):
            if count > MAX_YAML_TOKENS:
                raise SigmaRefused('YAML_UNSUPPORTED', 'the rule has too many YAML tokens')
            if isinstance(token, (yaml.tokens.AliasToken, yaml.tokens.AnchorToken, yaml.tokens.TagToken)):
                raise SigmaRefused('YAML_UNSUPPORTED', 'YAML aliases, anchors and tags are not supported')
            if isinstance(token, (yaml.tokens.BlockMappingStartToken, yaml.tokens.BlockSequenceStartToken,
                                  yaml.tokens.FlowMappingStartToken, yaml.tokens.FlowSequenceStartToken)):
                depth += 1
                if depth > MAX_YAML_DEPTH:
                    raise SigmaRefused('YAML_UNSUPPORTED', 'the rule is nested too deeply')
            elif isinstance(token, (yaml.tokens.BlockEndToken, yaml.tokens.FlowMappingEndToken,
                                    yaml.tokens.FlowSequenceEndToken)):
                depth -= 1
        documents = list(yaml.load_all(text, Loader=Strict))
    except SigmaRefused:
        raise
    except (yaml.YAMLError, ValueError, TypeError, RecursionError):
        raise SigmaRefused('YAML_UNSUPPORTED', 'the rule is not valid YAML') from None
    if len(documents) != 1 or type(documents[0]) is not dict:
        raise SigmaRefused('SCHEMA', 'a rule file must hold exactly one Sigma rule (rule collections are not supported)')
    return documents[0]


def _text(rule: dict[str, Any], key: str, limit: int, *, required: bool = False) -> str | None:
    value = rule.get(key)
    if value is None and not required:
        return None
    if type(value) is not str or not value.strip() or len(value) > limit or not value.isprintable():
        raise SigmaRefused('SCHEMA', f'"{key}" must be printable text of at most {limit} characters')
    return value.strip()


def _ipv4_form(value):
    """An IPv4-mapped IPv6 address, or mapped network of prefix 96 or more, as IPv4; anything else unchanged."""
    if isinstance(value, ipaddress.IPv6Address):
        return value.ipv4_mapped or value
    if isinstance(value, ipaddress.IPv6Network) and value.prefixlen >= 96 and value.network_address.ipv4_mapped:
        return ipaddress.IPv4Network((value.network_address.ipv4_mapped, value.prefixlen - 96))
    return value


def _values(field: str, modifier: str | None, value: object) -> list[object]:
    values = value if type(value) is list else [value]
    if not values or len(values) > MAX_VALUES:
        raise SigmaRefused('VALUE_UNSUPPORTED', f'field {_shown(field)} needs 1 to {MAX_VALUES} values')
    result = []
    for item in values:
        if type(item) is int and field == 'DestinationPort':
            if not 0 <= item <= 65535:
                raise SigmaRefused('VALUE_UNSUPPORTED', f'port {_shown(item)} is out of range')
            result.append(item)
            continue
        if type(item) is not str or not item or len(item) > MAX_VALUE_CHARS or not item.isprintable():
            raise SigmaRefused('VALUE_UNSUPPORTED',
                               f'field {_shown(field)} values must be non-empty text or port numbers (no nulls, '
                               'booleans or nested lists)')
        if any(c in item for c in '*?\\'):
            raise SigmaRefused('VALUE_UNSUPPORTED',
                               f'value {_shown(item)} uses a wildcard or escape; use |contains, |startswith or '
                               '|endswith instead')
        if field == 'DestinationPort':
            if not _PORT.fullmatch(item) or not 0 <= int(item) <= 65535:
                raise SigmaRefused('VALUE_UNSUPPORTED', f'port {_shown(item)} is not a number from 0 to 65535')
            result.append(int(item))
        elif field == 'DestinationIp':
            try:
                result.append(str(_ipv4_form(ipaddress.ip_network(item, strict=True))) if modifier == 'cidr'
                              else str(_ipv4_form(ipaddress.ip_address(item))))
            except ValueError:
                raise SigmaRefused('VALUE_UNSUPPORTED',
                                   f'{_shown(item)} is not an IP address' + (' network' if modifier else '')) from None
        elif field == 'Protocol':
            if item.lower() not in ('tcp', 'udp'):
                raise SigmaRefused('VALUE_UNSUPPORTED', f'protocol {_shown(item)} is not tcp or udp')
            result.append(item.lower())
        else:
            if not item.isascii():
                # Query names are ASCII and compare case-insensitively in ASCII only; lowercasing U+212A
                # KELVIN SIGN would give "k" and match names the rule never named.
                raise SigmaRefused('VALUE_UNSUPPORTED', f'value {_shown(item)} is not ASCII; DNS names are')
            value = item.lower()
            if not value.rstrip('.'):
                # An empty pattern would match every query name.
                raise SigmaRefused('VALUE_UNSUPPORTED', f'value {_shown(item)} is empty once its trailing dots are removed')
            # A trailing dot is the DNS root only where the pattern reaches the end of the name. In a startswith or
            # contains pattern it is a label boundary ('evil.' must not match 'evilnot.example'), so it stays.
            result.append(value if modifier in ('startswith', 'contains') else value.rstrip('.'))
    return result


def _selection(category: str, name: str, value: object) -> list[dict[str, Any]]:
    if type(value) is list:
        raise SigmaRefused('SELECTION_UNSUPPORTED',
                           f'selection {_shown(name)} is a list; only a mapping of fields is supported')
    if type(value) is not dict or not value or len(value) > MAX_FIELDS:
        raise SigmaRefused('SELECTION_UNSUPPORTED', f'selection {_shown(name)} must map 1 to {MAX_FIELDS} fields')
    parts = []
    for spec, values in value.items():
        field, bar, rest = spec.partition('|')
        modifier = rest if bar else None  # 'field|' names an empty, unknown modifier
        if field not in FIELDS[category]:
            supported = ', '.join(FIELDS[category])
            raise SigmaRefused('FIELD_UNSUPPORTED',
                               f'field {_shown(field)} is not supported for category {category} (supported: {supported})')
        attribute, modifiers = FIELDS[category][field]
        if modifier is not None and modifier not in modifiers:
            allowed = ', '.join(modifiers) or 'none'
            raise SigmaRefused('MODIFIER_UNSUPPORTED',
                               f'modifier {_shown(rest) or "(empty)"} is not supported on {field} '
                               f'(supported: {allowed})')
        parts.append(dict(field=field, attribute=attribute, modifier=modifier, values=_values(field, modifier, values)))
    return parts


def _condition(text: object, names: set[str]) -> Any:
    if type(text) is not str or not text.strip():
        raise SigmaRefused('CONDITION_UNSUPPORTED', 'the condition must be one text expression (lists are not supported)')
    if '|' in text:
        raise SigmaRefused('CONDITION_UNSUPPORTED',
                           '"1 of", "all of", wildcards and aggregations are not supported; use and, or, not, '
                           'parentheses and selection names')
    tokens = _TOKEN.findall(text)
    if ''.join(tokens) != re.sub(r'\s+', '', text) or len(tokens) > MAX_CONDITION_TOKENS:
        raise SigmaRefused('CONDITION_UNSUPPORTED', 'the condition could not be read')
    position = 0

    def take():
        nonlocal position
        position += 1
        return tokens[position - 1]

    def peek():
        return tokens[position] if position < len(tokens) else None

    def expression(depth):
        if depth > MAX_CONDITION_DEPTH:
            raise SigmaRefused('CONDITION_UNSUPPORTED', 'the condition is nested too deeply')
        node = term(depth)
        while peek() == 'or':
            take()
            node = ['or', node, term(depth)]
        return node

    def term(depth):
        node = factor(depth)
        while peek() == 'and':
            take()
            node = ['and', node, factor(depth)]
        return node

    def factor(depth):
        token = peek()
        if token is None:
            raise SigmaRefused('CONDITION_UNSUPPORTED', 'the condition ends too early')
        take()
        if token == 'not':
            return ['not', factor(depth + 1)]
        if token == '(':
            node = expression(depth + 1)
            if peek() != ')':
                raise SigmaRefused('CONDITION_UNSUPPORTED', 'a parenthesis in the condition is not closed')
            take()
            return node
        if token in names:
            return token
        if token in ('1', 'all', 'of', 'them', '|', 'count', 'near') or '*' in token:
            raise SigmaRefused('CONDITION_UNSUPPORTED',
                               '"1 of", "all of", wildcards and aggregations are not supported; use and, or, not, '
                               'parentheses and selection names')
        raise SigmaRefused('CONDITION_UNSUPPORTED', f'{_shown(token)} in the condition is not a selection of this rule')

    node = expression(0)
    if peek() is not None:
        raise SigmaRefused('CONDITION_UNSUPPORTED', f'unexpected {_shown(peek())} in the condition')
    return node


def read_rule(path: str | os.PathLike[str]) -> bytes:
    """Read one rule file: a regular file, not through a final symlink, within MAX_RULE_BYTES."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, 'O_CLOEXEC', 0))
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise SigmaRefused('SOURCE_UNSUPPORTED', 'a rule must be a regular file')
        data = os.read(fd, MAX_RULE_BYTES + 1)
        while len(data) <= MAX_RULE_BYTES:
            chunk = os.read(fd, MAX_RULE_BYTES + 1 - len(data))
            if not chunk:
                break
            data += chunk
        return data
    finally:
        os.close(fd)


def compile_rule(raw: bytes) -> dict[str, Any]:
    """Return the review-only form of one Sigma rule, or raise SigmaRefused naming what is unsupported."""
    rule = _document(raw)
    unknown = sorted(set(rule) - TOP_LEVEL)
    if unknown:
        raise SigmaRefused('SCHEMA', f'unknown rule attribute {_shown(unknown[0])}')
    title = _text(rule, 'title', 256, required=True)
    identifier = _text(rule, 'id', 64)
    level = _text(rule, 'level', 16)
    if level is not None and level not in LEVELS:
        raise SigmaRefused('SCHEMA', f'level {_shown(level)} is not one of {", ".join(LEVELS)}')
    logsource = rule.get('logsource')
    if type(logsource) is not dict or not set(logsource) <= {'category', 'product', 'service', 'definition'}:
        raise SigmaRefused('LOGSOURCE_UNSUPPORTED', 'logsource must name a category')
    category = logsource.get('category')
    if type(category) is not str or category not in FIELDS:
        raise SigmaRefused('LOGSOURCE_UNSUPPORTED',
                           f'category {_shown(category)} is not supported (supported: {", ".join(FIELDS)})')
    detection = rule.get('detection')
    if type(detection) is not dict or 'condition' not in detection:
        raise SigmaRefused('SCHEMA', 'detection must be a mapping with a condition')
    if 'timeframe' in detection:
        raise SigmaRefused('CONDITION_UNSUPPORTED', 'timeframe and aggregation rules are not supported')
    names = [name for name in detection if name != 'condition']
    if not names or len(names) > MAX_SELECTIONS:
        raise SigmaRefused('SELECTION_UNSUPPORTED', f'detection needs 1 to {MAX_SELECTIONS} selections')
    selections = {}
    for name in names:
        if not _IDENTIFIER.fullmatch(name) or name in ('and', 'or', 'not', 'of', 'them', 'all'):
            raise SigmaRefused('SELECTION_UNSUPPORTED', f'selection name {_shown(name)} is not a plain identifier')
        selections[name] = _selection(category, name, detection[name])
    return dict(schema=SCHEMA, title=title, id=identifier, level=level, category=category,
                selections=selections, condition=_condition(detection['condition'], set(selections)),
                detection_authority=False, containment_authority=False, action_authority='none')


def _part_matches(part: dict[str, Any], event: PacketEvent) -> bool:
    observed = getattr(event, part['attribute'])
    if observed is None:
        return False
    modifier, values = part['modifier'], part['values']
    if part['field'] == 'DestinationIp':
        try:
            address = ipaddress.ip_address(observed)
        except ValueError:
            return False
        # Rule operands are stored in IPv4 form when mapped; compare the event both as observed and in that
        # form, so a mapped peer matches its IPv4 value and an IPv6 range such as ::/0 still contains it.
        candidates = {address, _ipv4_form(address)}
        if modifier == 'cidr':
            return any(candidate in ipaddress.ip_network(value) for value in values for candidate in candidates)
        return any(candidate == ipaddress.ip_address(value) for value in values for candidate in candidates)
    if part['field'] == 'DestinationPort':
        return observed in values
    observed = str(observed).lower().rstrip('.')
    # A trailing dot kept in a contains or startswith value is a label boundary, and the end of the name is one too
    # (the root): 'evil.example.' matches c2.evil.example as it matches evil.example.org. A value without a trailing
    # dot matches the same names either way.
    rooted = observed + '.'
    if modifier == 'contains':
        return any(value in rooted for value in values)
    if modifier == 'startswith':
        return any(rooted.startswith(value) for value in values)
    if modifier == 'endswith':
        return any(observed.endswith(value) for value in values)
    return observed in values


def matches(rule: dict[str, Any], event: PacketEvent) -> bool:
    """Whether one packet event satisfies the rule's condition; every field of a selection must match."""
    def evaluate(node):
        if type(node) is str:
            return all(_part_matches(part, event) for part in rule['selections'][node])
        if node[0] == 'not':
            return not evaluate(node[1])
        left, right = evaluate(node[1]), evaluate(node[2])
        return left and right if node[0] == 'and' else left or right
    if rule['category'] == 'dns' and event.dns_query_name is None:
        return False  # a DNS rule says nothing about events without a query name
    return evaluate(rule['condition'])


def scan(rule: dict[str, Any], events: Iterable[PacketEvent]) -> dict[str, Any]:
    """Match a rule over events; at most MAX_MATCHES are listed, all are counted."""
    listed, total, scanned = [], 0, 0
    for event in events:
        scanned += 1
        if not matches(rule, event):
            continue
        total += 1
        if len(listed) < MAX_MATCHES:
            listed.append(dict(observed_at=event.observed_at.isoformat(), src_ip=event.src_ip, dst_ip=event.dst_ip,
                               dst_port=event.dst_port, protocol=event.protocol, query=event.dns_query_name))
    return dict(schema='megalodon-sigma-scan-v1', rule=dict(title=rule['title'], id=rule['id'], level=rule['level']),
                events_scanned=scanned, matched_total=total, matches=listed,
                matches_truncated=total > len(listed), detection_authority=False, action_authority='none')
