"""Dissector restriction, drop counts and opt-in offline fields for TShark."""
from __future__ import annotations

import json
import os
import stat
import struct
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from megalodon.managed_capture import capture_commands, drop_summary
from megalodon.offline import common, dissection, events, tshark
from megalodon.offline.common import Limits, OfflineError

TABLE = b''.join(b'Name\tSHORT\t' + name.encode() + b'\tT\tT\tT\n' for name in (
    *dissection.REQUIRED, *dissection.CARRIERS, 'dns', 'mdns', 'tls', 'quic', 'arp', 'dhcp',
    'dhcpv6', 'http'))
ROWS = b''.join(b'1795489200.000000000\t192.0.2.10\t198.51.100.20\n' for _ in dissection.probe_frames())


def runner(*, table=TABLE, full=ROWS, limited=ROWS):
    calls = []

    def run(arguments, stdin, cap):
        calls.append((arguments, stdin, cap))
        if arguments[:2] == ('-G', 'protocols'):
            return table
        return limited if '--only-protocols' in arguments else full
    return run, calls


# ------------------------------------------------------------- probe capture

def test_probe_capture_is_a_well_formed_pcap_of_every_packet_kind():
    capture = dissection.probe_capture()
    assert capture[:24] == tshark.EMPTY_PCAP and capture == dissection.probe_capture()
    offset, frames = 24, []
    while offset < len(capture):
        _seconds, micro, kept, original = struct.unpack_from('<IIII', capture, offset)
        assert kept == original and micro == 0 and 0 < kept <= 400
        frames.append(capture[offset + 16:offset + 16 + kept])
        offset += 16 + kept
    assert offset == len(capture) and tuple(frames) == dissection.probe_frames()
    ethertypes = [struct.unpack_from('!H', frame, 12)[0] for frame in frames]
    assert {0x0800, 0x86DD, 0x0806, 0x8100} == set(ethertypes)
    # IPv4 header checksums verify, so no dissector treats a frame as damaged.
    for frame, kind in zip(frames, ethertypes, strict=True):
        if kind == 0x0800:
            assert dissection._sum(frame[14:34]) == 0
    assert b'probe.megalodon.test' in frames[4] and frames[4][54] == 0x16  # TLS handshake record
    # The last frame is a response from port 53 with one A and one AAAA answer.
    assert struct.unpack_from('!HH', frames[-1], 34) == (53, 40000) and struct.unpack_from('!HH', frames[-1], 44) == (0x8180, 1)
    assert struct.unpack_from('!H', frames[-1], 48)[0] == 2


def test_wanted_protocols_follow_the_requested_fields():
    required, extra = dissection.wanted_protocols(tshark.FIELDS)
    assert required == dissection.REQUIRED and extra == tuple(
        name for name in dissection.CARRIERS)
    assert not {'dns', 'tls', 'arp', 'dhcp', 'quic'} & set(required + extra)
    required, extra = dissection.wanted_protocols(
        tshark.fields(True, tshark.TLS_FIELDS, tshark.LAN_FIELDS))
    assert {'dns', 'tls', 'arp', 'dhcp', 'dhcpv6', 'icmpv6'} <= set(required)
    assert {'mdns', 'llmnr', 'quic'} <= set(extra) and not set(required) & set(extra)


# ------------------------------------------------------------- restriction

def test_restriction_needs_an_identical_decode():
    run, calls = runner()
    protocols = dissection.restricted_protocols(tshark.FIELDS, run)
    assert set(dissection.REQUIRED) <= set(protocols) and 'http' not in protocols and 'dns' not in protocols
    assert [c[0][:2] for c in calls] == [('-G', 'protocols'), ('-n', '-r'), ('-n', '-r')]
    assert calls[1][1] == calls[2][1] == dissection.probe_capture()
    assert calls[2][0][-2:] == ('--only-protocols', ','.join(protocols))
    assert calls[2][0][:-2] == calls[1][0]


@pytest.mark.parametrize('changes', [
    {'table': None}, {'table': b''}, {'table': b'\xff\xff\t\xff\t\xff\n'},
    {'table': TABLE.replace(b'\tudp\t', b'\tudp-old\t')},   # a required protocol is missing
    {'full': None}, {'full': ROWS[:-40]}, {'full': ROWS.replace(b'192.0.2.10', b'192.0.2.11')},
    {'limited': None}, {'limited': b''}, {'limited': ROWS.replace(b'198.51.100.20', b'', 1)},
])
def test_any_doubt_leaves_dissection_unrestricted(changes):
    run, _ = runner(**changes)
    assert dissection.restricted_protocols(tshark.FIELDS, run) == ()


def test_unknown_optional_protocols_are_left_out_not_fatal():
    run, _ = runner(table=TABLE.replace(b'\tquic\t', b'\tgquic\t').replace(b'\tsll\t', b'\tsll1\t'))
    protocols = dissection.restricted_protocols(tshark.fields(False, tshark.TLS_FIELDS), run)
    assert 'tls' in protocols and 'quic' not in protocols and 'sll' not in protocols


def test_popen_runner_reports_failure_as_none():
    class Process:
        def __init__(self, code, output=b'out'):
            self.returncode, self.output, self.killed = code, output, False

        def communicate(self, data=None, timeout=None):
            return self.output, None

    seen = []

    def popen(argv, **kwargs):
        seen.append((argv, kwargs))
        return Process(0 if '-G' in argv else 1)
    run = dissection.popen_runner(popen, {'PATH': '/usr/bin'}, '/usr/bin/tshark')
    assert run(('-G', 'protocols'), None, 10) == b'out' and run(('-G', 'protocols'), None, 2) is None
    assert run(('-n',), b'x', 10) is None
    assert seen[0][0] == ['/usr/bin/tshark', '-G', 'protocols'] and seen[0][1]['env'] == {'PATH': '/usr/bin'}
    assert seen[0][1]['stdin'] == subprocess.DEVNULL and seen[2][1]['stdin'] == subprocess.PIPE

    def missing(argv, **kwargs):
        raise FileNotFoundError('no tshark')
    assert dissection.popen_runner(missing, {}, '/usr/bin/tshark')(('-G', 'protocols'), None, 10) is None


def test_commands_carry_only_a_proven_restriction():
    assert '--only-protocols' not in capture_commands('eth0')[1]
    capture, decode = capture_commands('eth0', protocols=('frame', 'eth', 'ip'))
    assert decode[-2:] == ['--only-protocols', 'frame,eth,ip'] and '--only-protocols' not in capture
    argv = tshark.fixed_argv(7, Limits(records=2), tshark.DNS_NAME_FIELDS, ('frame', 'eth'))
    assert argv[-2:] == ('--only-protocols', 'frame,eth')
    assert tuple(argv[i + 1] for i, v in enumerate(argv) if v == '-e') == tshark.FIELDS + tshark.DNS_NAME_FIELDS
    assert not {'-i', '-Y', '-f', '-x', '-V', '-O', '-J', '-w', '-X', '-z'} & set(argv)
    with pytest.raises(OfflineError, match='INVALID_FIELD_SELECTION'):
        tshark.fixed_argv(7, Limits(), ('http.host',))


# ------------------------------------------------------------- drop counts

@pytest.mark.parametrize('text, expected', [
    (b"Packets captured: 9\nPackets received/dropped on interface 'eth0': 9/0 (pcap:0/dumpcap:0/flushed:0/ps_ifdrop:0) (100.0%)\n", (9, 0)),
    (b"Capturing on 'wlp3s0'\nPackets received/dropped on interface 'wlp3s0': 50000/1234 (pcap:1200/dumpcap:0/flushed:34/ps_ifdrop:0) (97.6%)\n", (50000, 1234)),
    (b'', None), (b'dumpcap: Permission denied\n', None),
    (b"Packets received/dropped on interface 'eth0': many/0 (", None),
    (b"Packets received/dropped on interface 'eth0': 9999999999999/0 (", None),
    # Two interfaces: no single truthful count for the one selected.
    (b"Packets received/dropped on interface 'a': 1/0 (x)\nPackets received/dropped on interface 'b': 2/1 (x)\n", None),
])
def test_drop_summary_reads_only_the_two_counters(text, expected):
    assert drop_summary(text) == expected
    assert drop_summary(bytearray(text)) == expected
    assert drop_summary(text, interface='unrelated') is None


# ------------------------------------------------------------- offline opt-ins

@pytest.fixture
def offline(monkeypatch):
    monkeypatch.setattr(common, 'require_unprivileged_linux', lambda: None)
    monkeypatch.setattr(tshark, 'require_unprivileged_linux', lambda: None)
    original = os.lstat

    def lstat(path, *args, **kwargs):
        if path == tshark.EXECUTABLE:
            return SimpleNamespace(st_uid=0, st_mode=stat.S_IFREG | 0o755)
        return original(path, *args, **kwargs)
    monkeypatch.setattr(os, 'lstat', lstat)
    monkeypatch.setattr(os, 'getxattr', lambda *a, **kw: b'')
    calls, state = [], {'reject': (), 'limited': None}

    def row(extra):
        values = {'frame.time_epoch': '1788710400.5', 'ip.src': '192.0.2.10', 'ip.dst': '198.51.100.20',
                  'ip.proto': '17', 'udp.srcport': '40000', 'udp.dstport': '53', 'frame.len': '80',
                  'dns.flags.response': '0', 'dns.qry.name': 'probe.megalodon.test'}
        return '\t'.join(values.get(name, '') for name in tshark.FIELDS + extra).encode() + b'\n'

    def process(argv, **kwargs):
        calls.append((argv, kwargs))
        names = tuple(argv[i + 1] for i, v in enumerate(argv) if v == '-e')
        if '--version' in argv:
            return b'TShark (Wireshark) 4.6.4.\n'
        if argv[1:3] == ('-G', 'protocols'):
            return TABLE
        if kwargs.get('stdin_bytes') == tshark.EMPTY_PCAP:
            if set(names) & set(state['reject']):
                raise OfflineError('ANALYZER_FAILED')
            return b''
        if kwargs.get('stdin_bytes') is not None:
            assert kwargs['stdin_bytes'] == dissection.probe_capture()
            if '--only-protocols' in argv and state['limited'] is not None:
                return state['limited']
            return ROWS
        return row(names[len(tshark.FIELDS):])
    monkeypatch.setattr(tshark, '_bounded_process', process)
    return calls, state


def capture_file(tmp_path):
    (tmp_path / 'capture.pcap').write_bytes(tshark.EMPTY_PCAP)
    return str(tmp_path)


def test_offline_default_reads_no_names_and_restricts_dissection(tmp_path, offline):
    calls, _ = offline
    details = {}
    batch = tshark.replay(capture_file(tmp_path), 'capture.pcap', details=details)
    assert batch.records[0].dns_query_name is None and batch.adapter == 'tshark-fields-v1'
    argv = calls[-1][0]
    assert 'dns.qry.name' not in argv and argv[-2] == '--only-protocols'
    assert 'dns' not in argv[-1].split(',') and details['dissection'] == 'restricted'
    assert details['tls_fields'] == () and details['lan_fields'] == () and details['dns_names'] is False


def test_offline_opt_ins_read_the_live_capture_fields(tmp_path, offline):
    calls, state = offline
    state['reject'] = ('tls.handshake.ja4',)
    details = {}
    batch = tshark.replay(capture_file(tmp_path), 'capture.pcap', dns_names=True,
                          tls_fingerprints=True, lan_integrity=True, details=details)
    assert batch.records[0].dns_query_name == 'probe.megalodon.test'
    assert details['tls_fields'] == tuple(n for n in tshark.TLS_FIELDS if n != 'tls.handshake.ja4')
    assert details['lan_fields'] == tshark.LAN_FIELDS
    argv = calls[-1][0]
    assert {'dns', 'tls', 'arp', 'dhcp', 'dhcpv6', 'quic'} <= set(argv[-1].split(','))
    assert 'tls.handshake.ja4' not in argv and 'tls.handshake.ja3' in argv


def test_offline_falls_back_when_the_restricted_decode_differs(tmp_path, offline):
    calls, state = offline
    state['limited'] = ROWS[:-1] + b'X\n'
    details = {}
    tshark.replay(capture_file(tmp_path), 'capture.pcap', details=details)
    assert details['dissection'] == 'full' and '--only-protocols' not in calls[-1][0]


def test_bounded_process_hands_a_probe_capture_to_stdin(tmp_path):
    limits = Limits(stdout_bytes=4096, stderr_bytes=4096, timeout_seconds=10)
    env = {'PATH': '/usr/bin:/bin'}
    out = tshark._bounded_process(('/bin/cat',), env=env, cwd=str(tmp_path), limits=limits,
                                  stdin_bytes=b'probe-bytes')
    assert out == b'probe-bytes' and not list(tmp_path.iterdir())
    assert tshark._bounded_process(('/bin/cat',), env=env, cwd=str(tmp_path), limits=limits) == b''


# ------------------------------------------------------------- event export

def test_events_command_writes_validated_jsonl(tmp_path, offline, capsys):
    root = capture_file(tmp_path)
    assert events.main(['--input-root', root, '--input', 'capture.pcap', '--dns-names']) == 0
    out, err = capsys.readouterr()
    lines = out.splitlines()
    assert len(lines) == 1
    event = json.loads(lines[0])
    assert event['dns_query_name'] == 'probe.megalodon.test' and event['src_ip'] == '192.0.2.10'
    assert event['metadata'] == {'source_adapter': 'tshark-fields-v1'}
    summary = json.loads(err)
    assert summary == {'status': 'complete', 'events': 1, 'scanned_records': 1, 'skipped_records': 0,
                       'dns_names': True, 'tls_fingerprints': False, 'lan_integrity': False,
                       'dissection': 'restricted', 'tool_version': '4.6.4'}
    from megalodon.capture import iter_jsonl
    import io
    assert [e.dns_query_name for e in iter_jsonl(io.StringIO(out))] == ['probe.megalodon.test']


def test_events_command_fails_closed_without_output(tmp_path, offline, capsys):
    assert events.main(['--input-root', str(tmp_path), '--input', 'missing.pcap']) == 1
    out, err = capsys.readouterr()
    assert out == '' and json.loads(err)['status'] == 'failed' and str(tmp_path) not in err
    with pytest.raises(SystemExit) as stopped:
        events.main(['--input-root', str(tmp_path), '--bogus'])
    out, err = capsys.readouterr()
    assert stopped.value.code == 2 and out == '' and err == 'INVALID_ARGUMENTS\n'


@pytest.mark.skipif(not Path('/usr/bin/tshark').exists(), reason='TShark not installed')
def test_real_tshark_decodes_the_probe_capture_identically_when_restricted(tmp_path):
    env = {'PATH': '/usr/bin:/bin', 'HOME': str(tmp_path), 'LANG': 'C', 'LC_ALL': 'C'}
    run = dissection.popen_runner(subprocess.Popen, env, '/usr/bin/tshark')
    tls = tshark.probe_fields(tshark.TLS_FIELDS, subprocess.Popen, env)
    lan = tshark.lan_subset(tshark.probe_fields(tshark.LAN_FIELDS, subprocess.Popen, env))
    names = tshark.fields(True, tls, lan)
    decode = ['-n', '-r', '-', *dissection.FIELD_OPTIONS]
    for name in names:
        decode += ['-e', name]
    rows = run(tuple(decode), dissection.probe_capture(), dissection.PROBE_OUTPUT_BYTES).decode().splitlines()
    parsed = [tshark.parse_fields(row, dns_names=True, tls=tls, lan=lan) for row in rows[:6] + rows[7:]]
    assert parsed[1].dns_query_name == 'probe.megalodon.test' and parsed[4].tls_sni == 'probe.megalodon.test'
    assert parsed[6].arp_sender_mac == '02:00:00:00:00:01' and parsed[8].ra_router_lifetime == 1800
    table = run(('-G', 'protocols'), None, dissection.PROTOCOL_TABLE_BYTES)
    if b'\tquic\t' in table and run(('--only-protocols', 'frame', '-v'), None, 65536) is not None:
        # Wireshark 4.2 or later: the restriction must hold on this installation.
        assert set(dissection.REQUIRED) <= set(dissection.restricted_protocols(names, run))
