"""Measured boot: replay the firmware's TPM event log and compare it with the PCRs the TPM holds now.

`megalodon boot` hashes the files that start the machine and reads Secure Boot and lockdown, but it cannot say
whether what the firmware measured at boot agrees with what the TPM recorded. The firmware extends each
measurement into a TPM platform configuration register (PCR) and appends it to an event log, which the kernel
shows at ``/sys/kernel/security/tpm0/binary_bios_measurements``. `megalodon tpm check`:

* parses that log, in the TCG2 crypto-agile format (or the older SHA-1 format), with bounded sizes;
* replays it for each PCR bank the log records (SHA-1, SHA-256, SHA-384, SHA-512) and compares the result with
  the PCR values the kernel shows under ``/sys/class/tpm/tpm0/pcr-<bank>/`` (Linux 5.12 and later);
* reports a firmware or bootloader PCR (0 to 9) whose value the complete log does not explain as a finding, and
  a replay that differs from the recorded baseline;
* binds every result to the log's SHA-256, its format and this parser's version, so that a changed parser or a
  log that cannot be read is shown beside the earlier result rather than taken as a fresh match.

PCR 10 is extended by IMA from its own log and is not compared. PCRs 11 to 15 are also extended after the firmware
hands over (systemd, for example), so a difference there is shown but is not a finding.

No TPM, no event log, no read permission (the log is readable by root only), a truncated or malformed log, or a
missing bank is a gap, never a pass. Read-only: nothing is sent to the TPM, no quote or key is created, and
nothing is attested anywhere.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import stat
import struct
import tempfile

SCHEMA = 'megalodon-measured-boot-v1'
REPORT_SCHEMA = 'megalodon-measured-boot-report-v1'
PARSER_VERSION = 1
DEFAULT_MANIFEST = '~/.config/megalodon/tpm.json'
EVENT_LOG = 'sys/kernel/security/tpm0/binary_bios_measurements'
PCR_FOLDER = 'sys/class/tpm/tpm0'
TPM_FOLDER = 'sys/class/tpm'
MAX_LOG_BYTES = 16 * 1024 * 1024
MAX_EVENT_BYTES = 4 * 1024 * 1024
MAX_EVENTS = 100_000
MAX_MANIFEST_BYTES = 1024 * 1024
PCRS = 24
# TPM_ALG_ID: (bank name as sysfs and hashlib name it, digest size).
ALGORITHMS = {0x0004: ('sha1', 20), 0x000B: ('sha256', 32), 0x000C: ('sha384', 48), 0x000D: ('sha512', 64),
              0x0012: ('sm3_256', 32)}
BANKS = ('sha1', 'sha256', 'sha384', 'sha512')
EV_NO_ACTION = 0x00000003
SPEC_ID = b'Spec ID Event03\0'
STARTUP_LOCALITY = b'StartupLocality\0'
FIRMWARE_PCRS = frozenset(range(10))
IMA_PCR = 10
EVENT_TYPES = {0x0: 'EV_PREBOOT_CERT', 0x1: 'EV_POST_CODE', 0x3: 'EV_NO_ACTION', 0x4: 'EV_SEPARATOR',
               0x5: 'EV_ACTION', 0x6: 'EV_EVENT_TAG', 0x7: 'EV_S_CRTM_CONTENTS', 0x8: 'EV_S_CRTM_VERSION',
               0x9: 'EV_CPU_MICROCODE', 0xA: 'EV_PLATFORM_CONFIG_FLAGS', 0xB: 'EV_TABLE_OF_DEVICES',
               0xC: 'EV_COMPACT_HASH', 0xD: 'EV_IPL', 0xE: 'EV_IPL_PARTITION_DATA', 0xF: 'EV_NONHOST_CODE',
               0x10: 'EV_NONHOST_CONFIG', 0x11: 'EV_NONHOST_INFO', 0x12: 'EV_OMIT_BOOT_DEVICE_EVENTS',
               0x80000001: 'EV_EFI_VARIABLE_DRIVER_CONFIG', 0x80000002: 'EV_EFI_VARIABLE_BOOT',
               0x80000003: 'EV_EFI_BOOT_SERVICES_APPLICATION', 0x80000004: 'EV_EFI_BOOT_SERVICES_DRIVER',
               0x80000005: 'EV_EFI_RUNTIME_SERVICES_DRIVER', 0x80000006: 'EV_EFI_GPT_EVENT',
               0x80000007: 'EV_EFI_ACTION', 0x80000008: 'EV_EFI_PLATFORM_FIRMWARE_BLOB',
               0x80000009: 'EV_EFI_HANDOFF_TABLES', 0x8000000A: 'EV_EFI_PLATFORM_FIRMWARE_BLOB2',
               0x8000000B: 'EV_EFI_HANDOFF_TABLES2', 0x8000000C: 'EV_EFI_VARIABLE_BOOT2',
               0x800000E0: 'EV_EFI_VARIABLE_AUTHORITY', 0x800000E1: 'EV_EFI_SPDM_FIRMWARE_BLOB',
               0x800000E2: 'EV_EFI_SPDM_FIRMWARE_CONFIG'}

RULES = {
    'MEASURED_BOOT_MISMATCH': ('HIGH', ['T1542'], 'A firmware or bootloader PCR does not equal the replay of the '
                                                  'complete event log: something was measured that the log does not '
                                                  'record, or the log was altered.'),
    'MEASURED_BOOT_CHANGED': ('MEDIUM', ['T1542'], 'What the firmware measured at boot differs from the baseline: '
                                                   'the firmware, bootloader, Secure Boot keys or boot settings '
                                                   'changed. A firmware or bootloader update does this.'),
}


class MeasuredBootError(ValueError):
    pass


class LogError(ValueError):
    """The event log is malformed or truncated at `at` bytes, after `events` events."""
    def __init__(self, message, at, events):
        super().__init__(message)
        self.at, self.events = at, events


def _now():
    return datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def _finding(rule, subject, detail, **extra):
    severity, techniques, summary = RULES[rule]
    return dict(rule_id=rule, severity=severity, techniques=list(techniques), subject=subject, detail=detail,
                summary=summary, **extra)


# ------------------------------------------------------------------ parsing

def _take(data, at, size, events, what):
    if size < 0 or at + size > len(data):
        raise LogError(f'the log ends inside {what}', at, events)
    return data[at:at + size], at + size


def _spec_id(event_data):
    """{alg_id: digest size} from a Spec ID Event03 structure."""
    if len(event_data) < 28:
        raise ValueError('a Spec ID event too short to name its algorithms')
    count = struct.unpack_from('<I', event_data, 24)[0]
    if not 1 <= count <= 16 or len(event_data) < 28 + 4 * count:
        raise ValueError('a Spec ID event with an impossible algorithm count')
    sizes = {}
    for index in range(count):
        alg, size = struct.unpack_from('<HH', event_data, 28 + 4 * index)
        if not 1 <= size <= 64:
            raise ValueError('a Spec ID event with an impossible digest size')
        sizes[alg] = size
    return sizes


def parse(data):
    """The events of a TPM event log: dict(format, algorithms, events, startup_locality, error, parsed_bytes).

    A log that is malformed or ends inside an event keeps the events read before that point, with `error` saying
    where; a replay of it cannot establish a match."""
    events, at = [], 0
    result = dict(format=None, algorithms={}, events=events, startup_locality=None, error=None, parsed_bytes=0)
    try:
        header, at = _take(data, 0, 32, 0, 'the first event header')
        pcr, kind, sha1 = struct.unpack_from('<II', header, 0) + (header[8:28],)
        size = struct.unpack_from('<I', header, 28)[0]
        if size > MAX_EVENT_BYTES:
            raise LogError('the first event claims an impossible size', 28, 0)
        first, at = _take(data, at, size, 0, 'the first event')
        if kind == EV_NO_ACTION and first.startswith(SPEC_ID):
            try:
                sizes = _spec_id(first)
            except ValueError as exc:
                raise LogError(str(exc), 32, 0) from None
            result['format'] = 'tcg2-crypto-agile'
            result['algorithms'] = {ALGORITHMS.get(alg, (f'0x{alg:04x}', s))[0]: s for alg, s in sizes.items()}
            result['parsed_bytes'] = at
            _parse_agile(data, at, sizes, result)
        else:
            result['format'] = 'tcg1.2-sha1'
            result['algorithms'] = {'sha1': 20}
            events.append(dict(pcr=pcr, type=kind, digests={'sha1': sha1.hex()}, data=first))
            result['parsed_bytes'] = at
            _parse_sha1(data, at, result)
    except LogError as exc:
        result['error'] = f'{exc} (at byte {exc.at}, after {exc.events} events)'
    for event in events:
        if event['type'] == EV_NO_ACTION and event['pcr'] == 0 and event['data'].startswith(STARTUP_LOCALITY) and \
                len(event['data']) > len(STARTUP_LOCALITY):
            result['startup_locality'] = event['data'][len(STARTUP_LOCALITY)]
    return result


def _parse_agile(data, at, sizes, result):
    events = result['events']
    while at < len(data):
        if len(events) >= MAX_EVENTS:
            raise LogError(f'more than {MAX_EVENTS} events', at, len(events))
        head, at = _take(data, at, 12, len(events), 'an event header')
        pcr, kind, count = struct.unpack('<III', head)
        if pcr >= 32 or not 1 <= count <= 16:
            raise LogError('an event with an impossible PCR index or digest count', at - 12, len(events))
        digests = {}
        for _ in range(count):
            raw, at = _take(data, at, 2, len(events), 'a digest')
            alg = struct.unpack('<H', raw)[0]
            if alg not in sizes:
                raise LogError(f'an event digest for algorithm 0x{alg:04x}, which the log header does not declare',
                               at - 2, len(events))
            digest, at = _take(data, at, sizes[alg], len(events), 'a digest')
            digests[ALGORITHMS.get(alg, (f'0x{alg:04x}', 0))[0]] = digest.hex()
        raw, at = _take(data, at, 4, len(events), 'an event size')
        size = struct.unpack('<I', raw)[0]
        if size > MAX_EVENT_BYTES:
            raise LogError('an event claims an impossible size', at - 4, len(events))
        body, at = _take(data, at, size, len(events), 'an event')
        events.append(dict(pcr=pcr, type=kind, digests=digests, data=body))
        result['parsed_bytes'] = at


def _parse_sha1(data, at, result):
    events = result['events']
    while at < len(data):
        if len(events) >= MAX_EVENTS:
            raise LogError(f'more than {MAX_EVENTS} events', at, len(events))
        head, at = _take(data, at, 32, len(events), 'an event header')
        pcr, kind = struct.unpack_from('<II', head, 0)
        size = struct.unpack_from('<I', head, 28)[0]
        if pcr >= 32 or size > MAX_EVENT_BYTES:
            raise LogError('an event with an impossible PCR index or size', at - 32, len(events))
        body, at = _take(data, at, size, len(events), 'an event')
        events.append(dict(pcr=pcr, type=kind, digests={'sha1': head[8:28].hex()}, data=body))
        result['parsed_bytes'] = at


def replay(parsed):
    """{bank: {pcr: hex}} for each bank hashlib can compute, and the gaps of banks it cannot replay."""
    values, gaps = {}, []
    for bank, size in parsed['algorithms'].items():
        if bank not in hashlib.algorithms_available or bank not in BANKS:
            gaps.append(f'the event log records a {bank} bank, which this replay does not compute')
            continue
        registers, missing = {}, 0
        for event in parsed['events']:
            if event['type'] == EV_NO_ACTION:
                continue
            digest = event['digests'].get(bank)
            if digest is None:
                missing += 1
                continue
            pcr = event['pcr']
            if pcr not in registers:
                start = bytearray(size)
                if pcr == 0 and parsed['startup_locality'] is not None:
                    start[-1] = parsed['startup_locality']
                registers[pcr] = bytes(start)
            registers[pcr] = hashlib.new(bank, registers[pcr] + bytes.fromhex(digest)).digest()
        if missing:
            gaps.append(f'{missing} events carry no {bank} digest: the {bank} bank cannot be replayed')
            continue
        values[bank] = {pcr: value.hex() for pcr, value in sorted(registers.items())}
    return values, gaps


# ------------------------------------------------------------------ reading the machine

def _under(root, path):
    return os.path.join(root, path)


def read_pcrs(root='/'):
    """{bank: {pcr: hex}} from sysfs, for each bank the kernel exposes."""
    banks = {}
    for bank in BANKS:
        folder = _under(root, f'{PCR_FOLDER}/pcr-{bank}')
        if not os.path.isdir(folder):
            continue
        values = {}
        for pcr in range(PCRS):
            try:
                with open(os.path.join(folder, str(pcr)), 'rb') as handle:
                    text = handle.read(256).decode('ascii', 'replace').strip().lower()
            except OSError:
                continue
            if text and all(c in '0123456789abcdef' for c in text):
                values[pcr] = text
        if values:
            banks[bank] = values
    return banks


def read_log(root='/'):
    """(bytes or None, gap or None)."""
    path = _under(root, EVENT_LOG)
    try:
        with open(path, 'rb') as handle:
            data = handle.read(MAX_LOG_BYTES + 1)
    except FileNotFoundError:
        if not os.path.isdir(_under(root, TPM_FOLDER)) or not os.listdir(_under(root, TPM_FOLDER)):
            return None, 'no TPM is visible to the kernel: measured boot cannot be checked'
        return None, (f'/{EVENT_LOG} does not exist: the firmware passed no event log, or securityfs is not '
                      'mounted')
    except PermissionError:
        return None, f'/{EVENT_LOG} can be read by root only: run as root to replay it'
    except OSError as exc:
        return None, f'/{EVENT_LOG} cannot be read: {exc.strerror}'
    if len(data) > MAX_LOG_BYTES:
        return None, f'the event log is larger than {MAX_LOG_BYTES // (1024 * 1024)} MiB and was not replayed'
    if not data:
        return None, 'the event log is empty'
    return data, None


def snapshot(root='/'):
    data, gap = read_log(root)
    gaps = [gap] if gap else []
    pcrs = read_pcrs(root)
    result = dict(source=f'/{EVENT_LOG}', parser_version=PARSER_VERSION, format=None, log_sha256=None,
                  log_bytes=None, complete=False, algorithms={}, events=0, events_by_pcr={}, event_types={},
                  replay={}, pcr_banks=sorted(pcrs), comparison={})
    if data is None:
        return result, [], gaps
    parsed = parse(data)
    result.update(format=parsed['format'], log_sha256=hashlib.sha256(data).hexdigest(), log_bytes=len(data),
                  algorithms=parsed['algorithms'], events=len(parsed['events']),
                  complete=parsed['error'] is None)
    for event in parsed['events']:
        key = str(event['pcr'])
        result['events_by_pcr'][key] = result['events_by_pcr'].get(key, 0) + 1
        name = EVENT_TYPES.get(event['type'], f"0x{event['type']:08x}")
        result['event_types'][name] = result['event_types'].get(name, 0) + 1
    if parsed['error']:
        gaps.append(f'the event log is malformed or truncated: {parsed["error"]}. The events before that point are '
                    'replayed, but no PCR can be said to match')
    values, replay_gaps = replay(parsed)
    gaps += replay_gaps
    result['replay'] = {bank: {str(p): v for p, v in registers.items()} for bank, registers in values.items()}
    findings = []
    if not pcrs:
        gaps.append('the kernel shows no PCR values (/sys/class/tpm/tpm0/pcr-<bank>/ needs Linux 5.12 or later and '
                    'a TPM 2.0): the replay cannot be compared')
    for bank in sorted(set(values) - set(pcrs)):
        if pcrs:
            gaps.append(f'the TPM shows no {bank} PCR bank: the {bank} replay cannot be compared')
    for bank in sorted(set(pcrs) - set(parsed['algorithms'])):
        gaps.append(f'the TPM has a {bank} bank the event log records no digests for: it cannot be replayed')
    compared = 0
    for bank in sorted(set(values) & set(pcrs)):
        registers = values[bank]
        size = parsed['algorithms'][bank]
        statuses = {}
        for pcr in sorted((set(registers) | FIRMWARE_PCRS) - {IMA_PCR}):
            if pcr >= PCRS:
                continue
            actual = pcrs[bank].get(pcr)
            if actual is None:
                statuses[str(pcr)] = 'unreadable'
                continue
            expected = registers.get(pcr, '00' * size)
            if not result['complete']:
                statuses[str(pcr)] = 'not established (incomplete log)'
            elif expected == actual:
                statuses[str(pcr)] = 'match'
                compared += 1
            elif pcr in FIRMWARE_PCRS:
                statuses[str(pcr)] = 'mismatch'
                compared += 1
                findings.append(_finding('MEASURED_BOOT_MISMATCH', f'pcr:{bank}:{pcr}',
                                         f'PCR {pcr} ({bank}) is {actual}; the event log replays to {expected}',
                                         bank=bank, pcr=pcr, expected=expected, actual=actual))
            else:
                statuses[str(pcr)] = ('differs: extended after the firmware handed over (systemd, for example), '
                                      'which this log does not record')
        result['comparison'][bank] = statuses
    if values and pcrs and not compared and result['complete']:
        gaps.append('no PCR could be compared')
    if IMA_PCR in {e['pcr'] for e in parsed['events']} or any(IMA_PCR in r for r in values.values()):
        gaps.append('PCR 10 is extended by IMA from its own log and is not compared here')
    return result, findings, gaps


# ------------------------------------------------------------------ baseline

def _write(path, value):
    path = Path(path).expanduser()
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    handle, temporary = tempfile.mkstemp(prefix='.tpm-', dir=path.parent)
    try:
        os.fchmod(handle, 0o600)
        with os.fdopen(handle, 'w', encoding='utf-8') as stream:
            json.dump(value, stream, sort_keys=True)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    except BaseException:
        if os.path.exists(temporary):
            os.unlink(temporary)
        raise


def _read(path):
    path = Path(path).expanduser()
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        raise MeasuredBootError(f'no measured boot baseline at {path}; run megalodon tpm baseline') from None
    except OSError as exc:
        raise MeasuredBootError(f'measured boot baseline {path} cannot be opened: {exc.strerror}') from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise MeasuredBootError(f'measured boot baseline {path} must be a mode-600 file owned by you')
        raw = os.read(fd, MAX_MANIFEST_BYTES + 1)
    finally:
        os.close(fd)
    try:
        value = json.loads(raw)
    except (ValueError, RecursionError):
        raise MeasuredBootError('measured boot baseline is not valid JSON') from None
    if type(value) is not dict or value.get('schema') != SCHEMA or type(value.get('replay')) is not dict or \
            not all(type(r) is dict and all(type(v) is str for v in r.values()) for r in value['replay'].values()):
        raise MeasuredBootError('measured boot baseline is not a MEGALODON measured boot baseline')
    return value


def baseline(manifest=DEFAULT_MANIFEST, *, replace=False, root='/'):
    path = Path(manifest).expanduser()
    if path.exists() and not replace:
        raise MeasuredBootError(f'{path} exists; use accept to record the reviewed state')
    state, findings, gaps = snapshot(root)
    _write(path, dict(schema=SCHEMA, recorded_at=_now(), root=os.path.realpath(root), replay=state['replay'],
                      log_sha256=state['log_sha256'], format=state['format'], parser_version=PARSER_VERSION,
                      complete=state['complete']))
    return dict(schema=REPORT_SCHEMA, action='baseline', manifest=str(path), measured_boot=state,
                findings=findings, gaps=gaps)


def check(manifest=DEFAULT_MANIFEST, *, root=None):
    old = _read(manifest)
    root = root or old.get('root', '/')
    state, findings, gaps = snapshot(root)
    earlier = dict(recorded_at=old.get('recorded_at'), log_sha256=old.get('log_sha256'), format=old.get('format'),
                   parser_version=old.get('parser_version'), complete=old.get('complete'))
    if old.get('parser_version') != PARSER_VERSION:
        gaps.append(f"the baseline was replayed by parser version {old.get('parser_version')} and this is version "
                    f'{PARSER_VERSION}: a difference from it may come from the parser')
    if not state['replay']:
        gaps.append('no replay was possible now: the baseline cannot be compared, and its earlier result is not a '
                    'current match')
    elif not old['replay']:
        gaps.append('the baseline holds no replay: run megalodon tpm accept once the event log can be read')
    elif not state['complete'] or not old.get('complete'):
        gaps.append('the current or recorded event log is incomplete: the replay is not compared with the baseline')
    else:
        missing = sorted(set(old['replay']) - set(state['replay']))
        if missing:
            gaps.append(f"the baseline holds the {', '.join(missing)} bank{'s' if len(missing) > 1 else ''} and the "
                        'current replay does not: those registers were not compared')
        if not set(old['replay']) & set(state['replay']):
            gaps.append('no bank is in both the baseline and the current replay: nothing was compared')
        for bank in sorted(set(state['replay']) & set(old['replay'])):
            for pcr in sorted(FIRMWARE_PCRS):
                before, now = old['replay'][bank].get(str(pcr)), state['replay'][bank].get(str(pcr))
                if before != now:
                    findings.append(_finding('MEASURED_BOOT_CHANGED', f'pcr:{bank}:{pcr}',
                                             f'PCR {pcr} ({bank}) replays to {now or "nothing"}; the baseline '
                                             f'recorded {before or "nothing"}', bank=bank, pcr=pcr))
    return dict(schema=REPORT_SCHEMA, action='check', manifest=str(Path(manifest).expanduser()), checked_at=_now(),
                baseline=earlier, measured_boot=state, findings=findings, gaps=gaps,
                note='After a reviewed firmware or bootloader update, `megalodon tpm accept` records the new replay. '
                     'Nothing is sent to the TPM and nothing is attested.')


def accept(manifest=DEFAULT_MANIFEST, *, root=None):
    old = _read(manifest)
    return dict(baseline(manifest, replace=True, root=root or old.get('root', '/')), action='accept')
