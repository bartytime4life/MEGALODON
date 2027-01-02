"""Versioned Zeek conn.log import. Flow counts never become packet events."""

from __future__ import annotations

from decimal import Decimal, InvalidOperation
import json
import os

from .common import (MAX_BASELINE_BYTES, Batch, FlowRecord, LeftOut, Limits, LineBudget, OfflineError, ZeekLimits,
                     lines, open_input, require_unprivileged_linux, seconds_us, timestamp, uint, version)

TYPES = {
    'ts': 'time', 'uid': 'string', 'id.orig_h': 'addr', 'id.orig_p': 'port',
    'id.resp_h': 'addr', 'id.resp_p': 'port', 'proto': 'enum', 'service': 'string',
    'duration': 'interval', 'orig_bytes': 'count', 'resp_bytes': 'count',
    'conn_state': 'string', 'local_orig': 'bool', 'local_resp': 'bool',
    'missed_bytes': 'count', 'history': 'string', 'orig_pkts': 'count',
    'orig_ip_bytes': 'count', 'resp_pkts': 'count', 'resp_ip_bytes': 'count',
    'tunnel_parents': 'set[string]', 'ip_proto': 'count',
}
REQUIRED = frozenset({'ts', 'id.orig_h', 'id.orig_p', 'id.resp_h', 'id.resp_p',
                      'proto', 'conn_state', 'orig_pkts', 'resp_pkts',
                      'orig_ip_bytes', 'resp_ip_bytes'})
# Zeek's name for a flow that is not TCP, UDP or ICMP, such as IGMP, SCTP or ESP.
OTHER_TRANSPORT = 'unknown_transport'
ADAPTERS = {'json': 'zeek-conn-json-v1', 'tsv': 'zeek-conn-tsv-v1'}
MAX_FILES = 100
FILE_GAP_US = 600_000_000  # Ten minutes. Zeek writes a flow up to five minutes after it ends, so less could be ordinary.


def _object(pairs: list[tuple[str, object]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise OfflineError('DUPLICATE_JSON_KEY')
        result[key] = value
    return result


def _constant(_: str) -> None:
    raise OfflineError('NONFINITE_JSON_NUMBER')


def json_object(text: str) -> dict:
    # Bound nesting before decoding, independently of Python's recursion limit.
    if not isinstance(text, str) or len(text) > MAX_BASELINE_BYTES:
        raise OfflineError('JSON_SIZE_LIMIT')
    depth, quoted, escaped = 0, False, False
    for char in text:
        if quoted:
            if escaped:
                escaped = False
            elif char == chr(92):
                escaped = True
            elif char == '"':
                quoted = False
        elif char == '"':
            quoted = True
        elif char in '{[':
            depth += 1
            if depth > 4:
                raise OfflineError('JSON_DEPTH_LIMIT')
        elif char in '}]':
            depth -= 1
    try:
        data = json.loads(text, object_pairs_hook=_object, parse_float=Decimal,
                          parse_int=lambda value: uint(value, 2**63 - 1), parse_constant=_constant)
    except (ValueError, RecursionError, InvalidOperation):
        # Decimal refuses an exponent past its range with InvalidOperation, an ArithmeticError.
        raise OfflineError('INVALID_JSON') from None
    if not isinstance(data, dict):
        raise OfflineError('JSON_OBJECT_REQUIRED')
    return data


def parse_flow(data: dict, *, ordinary: bool = False) -> FlowRecord | LeftOut:
    """One checked flow. The pinned profile reader uses the default: any other transport refuses, and a duration is
    cut off below a microsecond. The ordinary import rounds the duration, and marks an `unknown_transport` flow whose
    other fields are all valid as `LeftOut`, to count."""
    if not REQUIRED <= data.keys() or not data.keys() <= TYPES.keys():
        raise OfflineError('ZEEK_SCHEMA_MISMATCH')
    # Validate all present fields, including those deliberately discarded below.
    for key, value in data.items():
        field_type = TYPES[key]
        if value is None and key not in REQUIRED:
            continue
        if field_type in {'string', 'addr', 'enum'}:
            if not isinstance(value, str) or len(value) > 256 or any(not 32 <= ord(c) <= 126 for c in value):
                raise OfflineError('INVALID_ZEEK_FIELD')
        elif field_type in {'port', 'count'}:
            uint(value, 65535 if field_type == 'port' else 2**40 - 1)
        elif field_type == 'bool':
            if type(value) is not bool:
                raise OfflineError('INVALID_ZEEK_FIELD')
        elif field_type == 'set[string]':
            if (not isinstance(value, list) or len(value) > 16 or
                    any(not isinstance(v, str) or len(v) > 64 or not (v.isascii() and v.isalnum()) for v in value)):
                raise OfflineError('INVALID_ZEEK_FIELD')
    other = ordinary and data['proto'] == OTHER_TRANSPORT
    if data['proto'] not in {'tcp', 'udp', 'icmp'} and not other:
        raise OfflineError('UNSUPPORTED_ZEEK_PROTOCOL')
    duration = data.get('duration')
    record = FlowRecord(
        observed_at=timestamp(data['ts']), src_ip=data['id.orig_h'], dst_ip=data['id.resp_h'],
        # The record checks every field of a flow that is left out too. UDP only stands in there for a name.
        protocol='UDP' if other else data['proto'].upper(), src_port=uint(data['id.orig_p'], 65535),
        dst_port=uint(data['id.resp_p'], 65535),
        duration_us=None if duration is None else seconds_us(duration, 604800, nearest=ordinary),
        orig_packets=uint(data['orig_pkts'], 2**31 - 1),
        resp_packets=uint(data['resp_pkts'], 2**31 - 1),
        byte_count=uint(data['orig_ip_bytes'], 2**40 - 1) + uint(data['resp_ip_bytes'], 2**40 - 1),
        conn_state=data['conn_state'],
    )
    if other:
        if data.get('ip_proto') is not None:
            uint(data['ip_proto'], 255)
        return LeftOut(record)
    if data.get('ip_proto') is not None:
        # FlowRecord has normalized both addresses and required one family.
        # A declaration of ICMPv6 on IPv4 (or ICMP on IPv6) is contradictory.
        expected = {'TCP': 6, 'UDP': 17,
                    'ICMP': 58 if ':' in record.src_ip else 1}[record.protocol]
        if uint(data['ip_proto'], 255) != expected:
            raise OfflineError('ZEEK_PROTOCOL_MISMATCH')
    return record


def _tsv_value(value: str, field: str) -> object:
    # Zeek's ASCII writer escapes non-printable bytes as \xXX and a literal
    # backslash as \\. Check every cell, including fields discarded by parse_flow.
    index = 0
    while index < len(value):
        if value[index] != '\\':
            index += 1
            continue
        if index + 1 < len(value) and value[index + 1] == '\\':
            index += 2
        elif (index + 3 < len(value) and value[index + 1] == 'x' and
              all(char in '0123456789abcdefABCDEF' for char in value[index + 2:index + 4])):
            index += 4
        else:
            raise OfflineError('INVALID_ZEEK_ESCAPE')
    if value == '-':
        return None
    field_type = TYPES[field]
    if field_type == 'bool':
        if value not in {'T', 'F'}:
            raise OfflineError('INVALID_ZEEK_FIELD')
        return value == 'T'
    if field_type == 'set[string]':
        return [] if value == '(empty)' else value.split(',')
    if field_type == 'string' and value == '(empty)':
        return ''
    return value


def _tsv_rows(stream, limits: Limits, *, ordinary: bool = False, already: int = 0,
              uids: list | None = None) -> tuple[FlowRecord | LeftOut, ...]:
    """Every row in order, with the flows the ordinary import leaves out. `uids` collects Zeek's own name for each."""
    headers: dict[str, list[str]] = {}
    records = []
    closed = False
    fixed = {'separator': ['\\x09'], 'set_separator': [','], 'empty_field': ['(empty)'],
             'unset_field': ['-'], 'path': ['conn']}
    for text in stream:
        if any((ord(c) < 32 and c != '\t') or ord(c) > 126 for c in text):
            raise OfflineError('INVALID_ZEEK_TEXT')
        if closed:
            raise OfflineError('DATA_AFTER_ZEEK_CLOSE')
        if text.startswith('#'):
            parts = text[1:].split(' ', 1) if text.startswith('#separator ') else text[1:].split('\t')
            key, values = parts[0], parts[1:]
            if key in headers or key not in {*fixed, 'open', 'close', 'fields', 'types'}:
                raise OfflineError('INVALID_ZEEK_HEADER')
            if key == 'close':
                if len(values) != 1 or not values[0] or len(values[0]) > 64:
                    raise OfflineError('INVALID_ZEEK_HEADER')
                closed = True
            elif records:
                raise OfflineError('ZEEK_SCHEMA_CHANGED')
            elif key in fixed and values != fixed[key]:
                raise OfflineError('INVALID_ZEEK_HEADER')
            elif key == 'open' and (len(values) != 1 or not values[0] or len(values[0]) > 64):
                raise OfflineError('INVALID_ZEEK_HEADER')
            elif key == 'fields':
                if (len(set(values)) != len(values) or not REQUIRED <= set(values) or
                        not set(values) <= TYPES.keys()):
                    raise OfflineError('ZEEK_SCHEMA_MISMATCH')
            elif key == 'types':
                if 'fields' not in headers or values != [TYPES[f] for f in headers['fields']]:
                    raise OfflineError('ZEEK_TYPE_MISMATCH')
            headers[key] = values
            continue
        if not {*fixed, 'fields', 'types'} <= headers.keys():
            raise OfflineError('INCOMPLETE_ZEEK_HEADER')
        if already + len(records) >= limits.records:
            raise OfflineError('RECORD_LIMIT')
        values = text.split('\t')
        fields = headers['fields']
        if len(values) != len(fields):
            raise OfflineError('ZEEK_COLUMN_MISMATCH')
        data = {key: _tsv_value(value, key) for key, value in zip(fields, values, strict=True)}
        records.append(parse_flow(data, ordinary=ordinary))
        if uids is not None:
            uids.append(data.get('uid'))
    if not closed or not {*fixed, 'fields', 'types'} <= headers.keys():
        raise OfflineError('INCOMPLETE_ZEEK_LOG')
    return tuple(records)


def _tsv_records(stream, limits: Limits) -> tuple[FlowRecord, ...]:
    """The pinned profile reader's rows: nothing is left out."""
    return _tsv_rows(stream, limits)


def _written_us(row: FlowRecord | LeftOut) -> int:
    """When a flow ended, close to when Zeek wrote it. A rotated file holds the flows that ended in its time."""
    flow = row.flow if type(row) is LeftOut else row
    return int(flow.observed_at.timestamp()) * 1_000_000 + flow.observed_at.microsecond + (flow.duration_us or 0)


def _gaps(files: list[tuple]) -> list[tuple[int, int]]:
    """Long stretches between one file and the next in which no flow was written."""
    spans = sorted((min(times), max(times)) for times in (list(map(_written_us, rows)) for rows in files) if times)
    latest, found = None, []
    for start, end in spans:
        if latest is not None and start - latest > FILE_GAP_US:
            found.append((latest, start))
        latest = end if latest is None else max(latest, end)
    return found


def replay(root: str, relative: str | list[str], *, format: str, producer_version: str,
           limits: Limits = ZeekLimits()) -> Batch:
    """One log, or several that make up one stretch of time. Any bad file refuses them all."""
    require_unprivileged_linux()
    if format not in ADAPTERS:
        raise OfflineError('UNSUPPORTED_ZEEK_FORMAT')
    tool_version = version(producer_version)
    names = [relative] if isinstance(relative, str) else list(relative)
    if not 1 <= len(names) <= MAX_FILES:
        raise OfflineError('INPUT_FILE_LIMIT')
    budget, files, size, compressed, scanned = LineBudget(limits), [], 0, 0, 0
    named = []  # Each file's flows with their Zeek names, so that two alike are not taken for one given twice.
    for name in names:
        with open_input(root, name, limits) as (fd, file_size):
            packed = os.pread(fd, 2, 0) == b'\x1f\x8b'
            size, compressed = size + file_size, compressed + packed
            if size > limits.input_bytes:
                raise OfflineError('INPUT_SIZE_LIMIT')
            stream, uids = lines(fd, limits, budget, packed=packed), []
            if format == 'tsv':
                rows = _tsv_rows(stream, limits, ordinary=True, already=scanned, uids=uids)
            else:
                rows = []
                for text in stream:
                    if scanned + len(rows) >= limits.records:
                        raise OfflineError('RECORD_LIMIT')
                    data = json_object(text)
                    rows.append(parse_flow(data, ordinary=True))
                    uids.append(data.get('uid'))
        scanned += len(rows)
        files.append(tuple(rows))
        if len(names) > 1:
            named.append(set(zip(uids, rows, strict=True)))
    records = [row for rows in files for row in rows if type(row) is not LeftOut]
    about = None
    if len(files) > 1:
        if sum(map(len, named)) != len(set().union(*named)):
            raise OfflineError('DUPLICATE_INPUT_FLOWS')
        records.sort(key=lambda record: record.observed_at)
    if len(files) > 1 or compressed:
        # From the first flow of any protocol: a gap can lie before the first one that is kept.
        first = min((_written_us(r) - ((r.flow if type(r) is LeftOut else r).duration_us or 0)
                     for rows in files for r in rows), default=0)
        about = {'count': len(files), 'compressed': compressed, 'unpacked_bytes': budget.total,
                 'gaps': [{'after_offset_us': after - first, 'before_offset_us': before - first}
                          for after, before in _gaps(files)]}
    return Batch(ADAPTERS[format], 'flow', tuple(records), scanned, scanned - len(records), size,
                 tool_version, 'operator_declared_unverified', about)
