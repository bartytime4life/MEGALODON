"""Measured boot (#1420): offline, labelled event-log fixtures for a match, a mismatch, a missing bank, a truncated
and a malformed log, denied access and no TPM. Every fixture is built here from synthetic digests; no TPM is used."""
from __future__ import annotations

import hashlib
import json
import struct

import pytest

from megalodon import measured_boot as mb

SHA1, SHA256 = 0x0004, 0x000B


def spec_event(algorithms=((SHA1, 20), (SHA256, 32))):
    body = mb.SPEC_ID + struct.pack('<IBBBBI', 0, 0, 2, 0, 2, len(algorithms))
    body += b''.join(struct.pack('<HH', a, s) for a, s in algorithms) + b'\0'
    return struct.pack('<II', 0, mb.EV_NO_ACTION) + bytes(20) + struct.pack('<I', len(body)) + body


def agile_event(pcr, kind, data, algorithms=('sha1', 'sha256'), locality=None):
    ids = {'sha1': SHA1, 'sha256': SHA256}
    if kind == mb.EV_NO_ACTION:
        digests = {a: bytes(hashlib.new(a).digest_size) for a in algorithms}
    else:
        digests = {a: hashlib.new(a, data).digest() for a in algorithms}
    out = struct.pack('<III', pcr, kind, len(digests))
    out += b''.join(struct.pack('<H', ids[a]) + d for a, d in digests.items())
    return out + struct.pack('<I', len(data)) + data


EVENTS = [(0, 0x8, b'firmware version 1.0'), (0, 0x80000008, b'firmware blob'), (7, 0x80000001, b'SecureBoot=1'),
          (4, 0x80000003, b'shimx64.efi'), (4, 0x80000003, b'grubx64.efi'), (8, 0xD, b'grub_cmd linux /vmlinuz'),
          (9, 0xD, b'/boot/vmlinuz'), (14, 0xD, b'MokList')]
EVENTS += [(pcr, 0x4, b'\0\0\0\0') for pcr in range(8)]          # separators


def build_log(events=EVENTS, *, locality=None):
    log = spec_event()
    if locality is not None:
        log += agile_event(0, mb.EV_NO_ACTION, mb.STARTUP_LOCALITY + bytes([locality]))
    return log + b''.join(agile_event(*e) for e in events)


def expected_pcrs(events=EVENTS, bank='sha256', locality=None):
    size = hashlib.new(bank).digest_size
    values = {}
    for pcr, _kind, data in events:
        start = bytearray(size)
        if pcr == 0 and locality is not None:
            start[-1] = locality
        values[pcr] = hashlib.new(bank, values.get(pcr, bytes(start)) + hashlib.new(bank, data).digest()).digest()
    return {p: v.hex() for p, v in values.items()}


def machine(tmp_path, log, banks=('sha1', 'sha256'), pcrs=None):
    root = tmp_path / 'root'
    (root / 'sys/class/tpm/tpm0').mkdir(parents=True)
    (root / 'sys/kernel/security/tpm0').mkdir(parents=True)
    if log is not None:
        (root / mb.EVENT_LOG).write_bytes(log)
    for bank in banks:
        folder = root / f'sys/class/tpm/tpm0/pcr-{bank}'
        folder.mkdir()
        values = (pcrs or {}).get(bank) or expected_pcrs(bank=bank)
        for pcr in range(24):
            folder.joinpath(str(pcr)).write_text(values.get(pcr, '00' * hashlib.new(bank).digest_size).upper() + '\n')
    return str(root)


def test_a_complete_log_that_replays_to_the_pcrs_matches(tmp_path):
    state, findings, gaps = mb.snapshot(machine(tmp_path, build_log()))
    assert findings == [] and gaps == []
    assert state['format'] == 'tcg2-crypto-agile' and state['complete'] is True
    assert state['parser_version'] == mb.PARSER_VERSION and len(state['log_sha256']) == 64
    assert state['comparison']['sha256']['0'] == 'match' and state['comparison']['sha1']['9'] == 'match'
    assert state['replay']['sha256']['7'] == expected_pcrs()[7]


def test_startup_locality_sets_pcr0s_starting_value(tmp_path):
    pcrs = {b: expected_pcrs(bank=b, locality=3) for b in ('sha1', 'sha256')}
    state, findings, _gaps = mb.snapshot(machine(tmp_path, build_log(locality=3), pcrs=pcrs))
    assert findings == [] and state['comparison']['sha256']['0'] == 'match'


def test_a_firmware_pcr_the_log_does_not_explain_is_a_finding(tmp_path):
    tampered = {b: expected_pcrs(bank=b) | {4: 'ab' * hashlib.new(b).digest_size} for b in ('sha1', 'sha256')}
    state, findings, _gaps = mb.snapshot(machine(tmp_path, build_log(), pcrs=tampered))
    assert {(f['rule_id'], f['bank'], f['pcr']) for f in findings} == {('MEASURED_BOOT_MISMATCH', 'sha1', 4),
                                                                       ('MEASURED_BOOT_MISMATCH', 'sha256', 4)}
    assert state['comparison']['sha256']['4'] == 'mismatch'


def test_a_later_pcr_that_differs_is_shown_but_not_found(tmp_path):
    later = {b: expected_pcrs(bank=b) | {14: 'cd' * hashlib.new(b).digest_size} for b in ('sha1', 'sha256')}
    state, findings, _gaps = mb.snapshot(machine(tmp_path, build_log(), pcrs=later))
    assert findings == [] and state['comparison']['sha256']['14'].startswith('differs')


def test_a_missing_bank_is_a_gap_not_a_pass(tmp_path):
    state, findings, gaps = mb.snapshot(machine(tmp_path, build_log(), banks=('sha256',)))
    assert findings == [] and 'sha1' not in state['comparison']
    assert any('no sha1 PCR bank' in g for g in gaps)
    state, findings, gaps = mb.snapshot(machine(tmp_path / 'b', build_log(), banks=('sha1', 'sha256', 'sha384')))
    assert any('sha384 bank the event log records no digests' in g for g in gaps)


def test_a_truncated_log_establishes_no_match(tmp_path):
    log = build_log()
    state, findings, gaps = mb.snapshot(machine(tmp_path, log[:-7]))
    assert findings == [] and state['complete'] is False
    assert any('malformed or truncated' in g and 'ends inside' in g for g in gaps)
    assert set(state['comparison']['sha256'].values()) == {'not established (incomplete log)'}


@pytest.mark.parametrize('damage', ['bad-pcr', 'undeclared-algorithm', 'huge-event', 'spec-count'])
def test_a_malformed_log_is_a_gap(tmp_path, damage):
    log = bytearray(build_log())
    first = len(spec_event())
    if damage == 'bad-pcr':
        log[first:first + 4] = struct.pack('<I', 99)
    elif damage == 'undeclared-algorithm':
        log[first + 12:first + 14] = struct.pack('<H', 0x0099)
    elif damage == 'huge-event':
        log[28:32] = struct.pack('<I', 2 ** 31)
    else:
        log[32 + 24:32 + 28] = struct.pack('<I', 200)
    parsed = mb.parse(bytes(log))
    assert parsed['error']
    _state, findings, gaps = mb.snapshot(machine(tmp_path, bytes(log)))
    assert findings == [] and any('malformed or truncated' in g for g in gaps)


def test_an_older_sha1_only_log_is_replayed(tmp_path):
    def event(pcr, kind, data):
        return struct.pack('<II', pcr, kind) + hashlib.sha1(data).digest() + struct.pack('<I', len(data)) + data
    log = b''.join(event(*e) for e in EVENTS)
    state, findings, _gaps = mb.snapshot(machine(tmp_path, log, banks=('sha1',)))
    assert state['format'] == 'tcg1.2-sha1' and findings == []
    assert state['comparison']['sha1']['4'] == 'match'


def test_no_tpm_no_log_and_denied_access_are_gaps(tmp_path, monkeypatch):
    empty = tmp_path / 'empty'
    empty.mkdir()
    _state, findings, gaps = mb.snapshot(str(empty))
    assert findings == [] and gaps == ['no TPM is visible to the kernel: measured boot cannot be checked']
    _state, _f, gaps = mb.snapshot(machine(tmp_path, None))
    assert any('does not exist' in g for g in gaps)
    root = machine(tmp_path / 'denied', build_log())
    real_open = open

    def refuse(path, *a, **k):
        if str(path).endswith('binary_bios_measurements'):
            raise PermissionError(13, 'Permission denied')
        return real_open(path, *a, **k)
    monkeypatch.setattr('builtins.open', refuse)
    _state, findings, gaps = mb.snapshot(root)
    assert findings == [] and any('root only' in g for g in gaps)


def test_baseline_check_reports_a_changed_replay_and_a_changed_parser(tmp_path, monkeypatch):
    manifest = tmp_path / 'tpm.json'
    root = machine(tmp_path, build_log())
    mb.baseline(manifest, root=root)
    assert oct(manifest.stat().st_mode & 0o777) == '0o600'
    assert mb.check(manifest)['findings'] == []
    changed = EVENTS[:3] + [(4, 0x80000003, b'other-grub.efi')] + EVENTS[4:]
    root = machine(tmp_path / 'later', build_log(changed),
                   pcrs={b: expected_pcrs(changed, bank=b) for b in ('sha1', 'sha256')})
    result = mb.check(manifest, root=root)
    assert {(f['rule_id'], f['pcr']) for f in result['findings']} == {('MEASURED_BOOT_CHANGED', 4)}
    assert result['baseline']['parser_version'] == mb.PARSER_VERSION
    monkeypatch.setattr(mb, 'PARSER_VERSION', mb.PARSER_VERSION + 1)
    assert any('parser version' in g for g in mb.check(manifest, root=root)['gaps'])
    # A log that cannot be read now never reads as the earlier match.
    gone = mb.check(manifest, root=str(tmp_path / 'empty-root'))
    assert gone['findings'] == [] and any('earlier result is not a current match' in g for g in gone['gaps'])


def test_a_baseline_changed_by_hand_is_refused(tmp_path):
    manifest = tmp_path / 'tpm.json'
    manifest.write_text(json.dumps(dict(schema=mb.SCHEMA, replay={'sha256': {'0': 1}})))
    manifest.chmod(0o600)
    with pytest.raises(mb.MeasuredBootError):
        mb.check(manifest)


def test_a_bootloader_pcr_with_no_logged_events_is_still_compared(tmp_path):
    """PCRs 8 and 9 belong to the bootloader: a value there that no event explains is a mismatch, not silence."""
    events = [e for e in EVENTS if e[0] not in (8, 9)]
    pcrs = {b: expected_pcrs(events, bank=b) | {8: 'ef' * hashlib.new(b).digest_size} for b in ('sha1', 'sha256')}
    state, findings, _gaps = mb.snapshot(machine(tmp_path, build_log(events), pcrs=pcrs))
    assert {(f['bank'], f['pcr']) for f in findings} == {('sha1', 8), ('sha256', 8)}
    assert state['comparison']['sha256']['9'] == 'match'


def test_a_baseline_bank_the_current_replay_lacks_is_a_gap(tmp_path):
    manifest = tmp_path / 'tpm.json'
    mb.baseline(manifest, root=machine(tmp_path, build_log()))
    sha1_only = spec_event(((SHA1, 20),)) + b''.join(agile_event(*e, algorithms=('sha1',)) for e in EVENTS)
    result = mb.check(manifest, root=machine(tmp_path / 'later', sha1_only, banks=('sha1',)))
    assert result['findings'] == []
    assert any('holds the sha256 bank and the current replay does not' in g for g in result['gaps'])
