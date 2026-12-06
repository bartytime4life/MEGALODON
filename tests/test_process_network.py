"""Read-only socket-to-program map over synthetic /proc trees."""
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import socket
import subprocess
import sys

import pytest

from megalodon import process_network
from megalodon import process_network as pn
from megalodon.process_network import MAX_PROGRAMS, SCHEMA, review, sockets

NOW = '2026-10-18T08:00:00Z'
HEAD = '  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n'
UID = os.getuid()


@pytest.fixture(autouse=True)
def passive(monkeypatch):
    def refuse(*args, **kwargs):
        raise AssertionError('the process review must never send traffic or run a program')
    for name in ('create_connection', 'getaddrinfo'):
        monkeypatch.setattr(socket, name, refuse)
    for name in ('run', 'Popen', 'call', 'check_call', 'check_output'):
        monkeypatch.setattr(subprocess, name, refuse)
    monkeypatch.setattr(os, 'kill', refuse)


def endpoint(address, port, order=sys.byteorder):
    packed = ipaddress.ip_address(address).packed
    return ''.join(f'{int.from_bytes(packed[i:i + 4], order):08X}' for i in range(0, len(packed), 4)) + f':{port:04X}'


def row(local, remote, state, inode):
    return f'   0: {endpoint(*local)} {endpoint(*remote)} {state} 00000000:00000000 00:00000000 00000000  1000        0 {inode} 1\n'


def proc(root, pid, exe, inodes, comm='prog', ppid=1, cmdline=b''):
    base = root/'proc'/str(pid)
    (base/'fd').mkdir(parents=True)
    os.symlink(exe, base/'exe')
    (base/'comm').write_text(comm + '\n')
    (base/'stat').write_text(f'{pid} ({comm}) S {ppid} 1 1 0\n')
    (base/'cmdline').write_bytes(cmdline)
    for index, inode in enumerate(inodes):
        os.symlink(f'socket:[{inode}]', base/'fd'/str(index + 3))
    os.symlink('/dev/null', base/'fd'/'0')


def tables(root, tcp=(), tcp6=(), udp=(), udp6=(), ipv6=True):
    (root/'proc/net').mkdir(parents=True, exist_ok=True)
    for name, rows in (('tcp', tcp), ('udp', udp)) + ((('tcp6', tcp6), ('udp6', udp6)) if ipv6 else ()):
        (root/'proc/net'/name).write_text(HEAD + ''.join(rows))
    if ipv6:
        (root/'proc/net/if_inet6').write_text('')


@pytest.fixture
def host(tmp_path):
    tables(tmp_path,
           tcp=[row(('192.168.1.5', 51000), ('203.0.113.9', 443), '01', 101),
                row(('0.0.0.0', 8080), ('0.0.0.0', 0), '0A', 102),
                row(('127.0.0.1', 5000), ('127.0.0.1', 51001), '01', 103),
                row(('127.0.0.1', 631), ('0.0.0.0', 0), '0A', 104),
                row(('192.168.1.5', 51002), ('203.0.113.10', 443), '01', 105)],
           tcp6=[row(('::ffff:192.168.1.5', 51003), ('::ffff:198.51.100.7', 22), '01', 106),
                 row(('2001:db8::5', 51004), ('2001:db8::9', 443), '06', 107)],
           udp=[row(('0.0.0.0', 5353), ('0.0.0.0', 0), '07', 108)])
    (tmp_path/'proc/1').mkdir(parents=True)
    (tmp_path/'proc/1/comm').write_text('systemd\n')
    proc(tmp_path, 200, '/usr/bin/curl', [101, 103], comm='curl', cmdline=b'curl\0--token=SECRET-VALUE\0')
    proc(tmp_path, 201, '/usr/bin/curl', [105], comm='curl')
    proc(tmp_path, 300, '/home/u/.cache/x (deleted)', [102], comm='x')
    proc(tmp_path, 301, '/memfd:payload (deleted)', [106], comm='payload')
    proc(tmp_path, 302, '/tmp/tool', [107, 108], comm='tool')
    proc(tmp_path, 303, '/usr/sbin/cupsd', [104], comm='cupsd')
    proc(tmp_path, 304, '/usr/bin/idle', [], comm='idle')
    return tmp_path


def by_exe(result):
    return {r['executable']: r for r in result['programs']}


def test_programs_are_named_by_executable_with_counts_and_remotes(host):
    result = review(host, uid=UID, now=lambda: NOW)
    rows = by_exe(result)
    curl = rows['/usr/bin/curl']
    assert curl['processes'] == 2 and curl['established'] == 2 and curl['parent'] == 'systemd'
    assert curl['remotes'] == ['203.0.113.10:443', '203.0.113.9:443'] and curl['flags'] == []
    assert rows['/memfd:payload']['remotes'] == ['198.51.100.7:22']  # IPv4-mapped peers show as IPv4
    assert rows['/tmp/tool']['other'] == 1 and rows['/tmp/tool']['listening'] == 1  # TIME_WAIT and a bound UDP socket
    assert '/usr/sbin/cupsd' not in rows and '/usr/bin/idle' not in rows  # loopback-only and socket-free programs
    assert result['schema'] == SCHEMA and result['action_authority'] == 'none' and result['action_status'] == 'not_attempted'
    assert 'SECRET-VALUE' not in json.dumps(result)


def test_flags_and_review_ordering(host):
    result = review(host, uid=UID, now=lambda: NOW)
    rows = by_exe(result)
    assert rows['/home/u/.cache/x']['flags'] == ['EXECUTABLE_DELETED']
    assert rows['/memfd:payload']['flags'] == ['EXECUTABLE_IN_MEMORY']  # not also reported as deleted
    assert rows['/tmp/tool']['flags'] == ['EXECUTABLE_IN_TEMPORARY']
    assert [bool(r['flags']) for r in result['programs']] == [True, True, True, False]
    assert result['flagged_total'] == 3 and result['programs_total'] == 4


def test_other_accounts_are_not_reviewed(host):
    result = review(host, uid=UID + 1, now=lambda: NOW)
    assert result['programs'] == [] and result['processes_reviewed'] == 0
    assert any('other accounts and of root' in gap for gap in result['gaps'])


def test_program_list_is_bounded_with_flagged_programs_first(tmp_path):
    rows = [row(('192.168.1.5', 40000 + i), ('203.0.113.9', 443), '01', 1000 + i) for i in range(MAX_PROGRAMS + 4)]
    tables(tmp_path, tcp=rows)
    for i in range(MAX_PROGRAMS + 3):
        proc(tmp_path, 400 + i, f'/usr/bin/p{i:02d}', [1000 + i])
    proc(tmp_path, 900, '/tmp/late', [1000 + MAX_PROGRAMS + 3])
    result = review(tmp_path, uid=UID, now=lambda: NOW)
    assert len(result['programs']) == MAX_PROGRAMS and result['programs_total'] == MAX_PROGRAMS + 4
    assert result['programs'][0]['executable'] == '/tmp/late'
    assert any(gap.startswith(f'{MAX_PROGRAMS + 4} programs hold network sockets') for gap in result['gaps'])


def test_scan_and_table_bounds_are_disclosed(host, monkeypatch):
    monkeypatch.setattr(process_network, 'MAX_FD_LINKS', 2)
    result = review(host, uid=UID, now=lambda: NOW)
    assert result['scan_complete'] is False and any('process scan stopped' in gap for gap in result['gaps'])
    monkeypatch.setattr(process_network, 'MAX_FD_LINKS', 65536)
    monkeypatch.setattr(process_network, 'MAX_TABLE_READ', 200)
    result = review(host, uid=UID, now=lambda: NOW)
    assert result['tables_complete'] is False and any('not fully read' in gap for gap in result['gaps'])


def test_missing_ipv6_tables_are_complete_only_without_ipv6(tmp_path):
    tables(tmp_path, tcp=[row(('192.168.1.5', 1), ('203.0.113.9', 443), '01', 5)], ipv6=False)
    assert sockets(tmp_path)[1] is True
    (tmp_path/'proc/net/if_inet6').write_text('')
    assert sockets(tmp_path)[1] is False


def test_addresses_decode_in_host_byte_order(tmp_path, monkeypatch):
    monkeypatch.setattr(process_network, '_BYTE_ORDER', 'big')
    (tmp_path/'proc/net').mkdir(parents=True)
    line = (f"   0: {endpoint('192.168.1.5', 1, 'big')} {endpoint('203.0.113.9', 443, 'big')} 01 0:0 0:0 0 0 0 9 1\n")
    (tmp_path/'proc/net/tcp').write_text(HEAD + line)
    six = f"   0: {endpoint('2001:db8::5', 1, 'big')} {endpoint('2001:db8::9', 443, 'big')} 01 0:0 0:0 0 0 0 10 1\n"
    (tmp_path/'proc/net/tcp6').write_text(HEAD + six)
    found, _ = sockets(tmp_path)
    assert found[9]['remote'] == '203.0.113.9:443' and found[10]['remote'] == '[2001:db8::9]:443'


def test_text_is_bounded_by_escaped_size(tmp_path):
    long = '/opt/' + '\U0001F600' * 200
    tables(tmp_path, tcp=[row(('192.168.1.5', 1), ('203.0.113.9', 443), '01', 7)])
    proc(tmp_path, 500, long, [7], comm='\U0001F600' * 5)
    shown = review(tmp_path, uid=UID, now=lambda: NOW)['programs'][0]
    assert all(len(json.dumps(shown[k])) <= process_network.MAX_TEXT_BYTES for k in ('program', 'executable', 'parent'))
    assert shown['executable'].endswith('...')


@pytest.mark.parametrize('field', ['-0000001:01BB', '0000_001:01BB', '0A00000+:01BB', 'C0A80105:-001', 'zzzzzzzz:01BB'])
def test_signed_or_non_hex_endpoints_are_skipped(tmp_path, field):
    (tmp_path/'proc/net').mkdir(parents=True)
    good = f"   0: {endpoint('192.168.1.5', 1)} {endpoint('203.0.113.9', 443)} 01 0:0 0:0 0 0 0 9 1\n"
    bad = f"   1: {field} {endpoint('203.0.113.9', 443)} 01 0:0 0:0 0 0 0 10 1\n"
    (tmp_path/'proc/net/tcp').write_text(HEAD + good + bad)
    found, _ = sockets(tmp_path)
    assert set(found) == {9}


def namespace(root, pid, name, rows=()):
    (root/'proc'/str(pid)/'ns').mkdir(parents=True, exist_ok=True)
    os.symlink(f'net:[{name}]', root/'proc'/str(pid)/'ns/net')
    if rows is not None:
        (root/'proc'/str(pid)/'net').mkdir(parents=True, exist_ok=True)
        (root/'proc'/str(pid)/'net/tcp').write_text(HEAD + ''.join(rows))
        (root/'proc'/str(pid)/'net/udp').write_text(HEAD)


def test_processes_in_another_network_namespace_use_its_tables(host):
    (host/'proc/self/ns').mkdir(parents=True)
    os.symlink('net:[1]', host/'proc/self/ns/net')
    proc(host, 700, '/usr/bin/podman-app', [900], comm='app')
    namespace(host, 700, 2, [row(('10.88.0.5', 40000), ('198.51.100.20', 443), '01', 900)])
    proc(host, 701, '/usr/bin/curl', [101], comm='curl')
    namespace(host, 701, 1, rows=None)  # the HUD's own namespace reads /proc/net
    result = review(host, uid=UID, now=lambda: NOW)
    rows = by_exe(result)
    assert rows['/usr/bin/podman-app']['remotes'] == ['198.51.100.20:443']
    assert rows['/usr/bin/curl']['processes'] == 3 and result['tables_complete'] is True


def test_namespaces_beyond_the_limit_are_disclosed(host, monkeypatch):
    monkeypatch.setattr(process_network, 'MAX_NAMESPACES', 1)
    for index in range(3):
        proc(host, 710 + index, f'/usr/bin/ns{index}', [910 + index])
        namespace(host, 710 + index, 10 + index, [row(('10.88.0.5', 40000), ('198.51.100.20', 443), '01', 910 + index)])
    result = review(host, uid=UID, now=lambda: NOW)
    assert '/usr/bin/ns0' in by_exe(result) and '/usr/bin/ns2' not in by_exe(result)
    assert result['tables_complete'] is False
    assert any(gap.startswith('2 more network namespaces were not read') for gap in result['gaps'])


def test_shared_sockets_are_counted_once_per_program(tmp_path):
    tables(tmp_path, tcp=[row(('0.0.0.0', 8080), ('0.0.0.0', 0), '0A', 1), row(('192.168.1.5', 2), ('203.0.113.9', 443), '01', 2)])
    proc(tmp_path, 800, '/usr/sbin/server', [1, 1, 2], comm='server')  # a duplicated descriptor
    proc(tmp_path, 801, '/usr/sbin/server', [1], comm='server')        # a worker inheriting the listener
    server = review(tmp_path, uid=UID, now=lambda: NOW)['programs'][0]
    assert server['processes'] == 2 and server['listening'] == 1 and server['established'] == 1


def test_proc_entries_are_chosen_in_bounded_memory(host, monkeypatch):
    monkeypatch.setattr(process_network, 'MAX_PROC_ENTRIES', 3)
    result = review(host, uid=UID, now=lambda: NOW)
    assert result['scan_complete'] is False and result['processes_reviewed'] <= 3
    assert any(gap.startswith('The process scan stopped at 3 process entries') for gap in result['gaps'])


def test_a_socket_from_another_namespace_is_still_matched(host):
    # Socket activation: a PrivateNetwork= service holds a listener created in the host namespace.
    (host/'proc/self/ns').mkdir(parents=True)
    os.symlink('net:[1]', host/'proc/self/ns/net')
    proc(host, 720, '/usr/lib/activated', [102, 920], comm='activated')
    namespace(host, 720, 3, [row(('10.0.3.2', 41000), ('198.51.100.30', 443), '01', 920)])
    rows = by_exe(review(host, uid=UID, now=lambda: NOW))
    assert rows['/usr/lib/activated']['listening'] == 1 and rows['/usr/lib/activated']['established'] == 1


def hashed_host(tmp_path, content=b'\x7fELF fake program'):
    binary = tmp_path/'bin-store'/'tool'
    binary.parent.mkdir()
    binary.write_bytes(content)
    tables(tmp_path, tcp=[row(('192.168.1.5', 1), ('203.0.113.9', 443), '01', 7)])
    proc(tmp_path, 500, str(binary), [7], comm='tool')
    return binary


@pytest.fixture(autouse=True)
def fresh_hash_cache(monkeypatch):
    process_network._hashes.clear()
    monkeypatch.setattr(process_network, '_hasher', None)
    yield
    process_network._hashes.clear()


def test_listed_executables_are_hashed_once_per_file_identity(tmp_path, monkeypatch):
    import hashlib
    binary = hashed_host(tmp_path)
    shown = review(tmp_path, uid=UID, now=lambda: NOW)['programs'][0]
    assert shown['hash_status'] == 'hashed' and shown['sha256'] == hashlib.sha256(binary.read_bytes()).hexdigest()
    hashing = []
    original = hashlib.sha256
    monkeypatch.setattr(process_network.hashlib, 'sha256', lambda *a: hashing.append(1) or original(*a))
    again = review(tmp_path, uid=UID, now=lambda: NOW)['programs'][0]
    assert again['sha256'] == shown['sha256'] and hashing == []  # served from the identity cache, not re-read
    binary.write_bytes(b'\x7fELF a different program')  # a new identity is hashed again
    same_size = review(tmp_path, uid=UID, now=lambda: NOW)['programs'][0]['sha256']
    stamp = binary.stat()
    binary.write_bytes(b'\x7fELF a sneakier program!')  # same size, modification time set back
    os.utime(binary, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
    assert review(tmp_path, uid=UID, now=lambda: NOW)['programs'][0]['sha256'] != same_size
    assert review(tmp_path, uid=UID, now=lambda: NOW)['programs'][0]['sha256'] != shown['sha256']


@pytest.mark.parametrize('setting, value, status', [('MAX_HASH_FILE', 4, 'too_large'), ('MAX_HASH_REVIEW', 4, 'deferred')])
def test_hash_bounds_are_reported(tmp_path, monkeypatch, setting, value, status):
    hashed_host(tmp_path)
    monkeypatch.setattr(process_network, setting, value)
    result = review(tmp_path, uid=UID, now=lambda: NOW)
    assert result['programs'][0]['hash_status'] == status and result['programs'][0]['sha256'] is None
    assert any(gap.startswith('1 executable was not hashed in this review') for gap in result['gaps']) == (
        status == 'deferred')


def test_unreadable_and_changing_executables_are_not_hashed(tmp_path, monkeypatch):
    binary = hashed_host(tmp_path)
    original = os.read
    def growing(fd, n):
        data = original(fd, n)
        if data:
            with open(binary, 'ab') as handle:
                handle.write(b'more')
        return data
    monkeypatch.setattr(os, 'read', growing)
    assert review(tmp_path, uid=UID, now=lambda: NOW)['programs'][0]['hash_status'] == 'changed'
    monkeypatch.setattr(os, 'read', original)
    binary.unlink()
    shown = review(tmp_path, uid=UID, now=lambda: NOW)['programs'][0]
    assert shown['hash_status'] == 'unreadable' and shown['sha256'] is None


def test_processes_running_different_files_at_one_path_get_separate_rows(tmp_path, monkeypatch):
    # A rolling update: the old process still runs the replaced file at the same path.
    old, new = hashed_host(tmp_path, b'\x7fELF old build'), tmp_path/'bin-store'/'tool-new'
    new.write_bytes(b'\x7fELF new build!')
    tables(tmp_path, tcp=[row(('192.168.1.5', 1), ('203.0.113.9', 443), '01', 7),
                          row(('192.168.1.5', 2), ('203.0.113.9', 443), '01', 8)])
    proc(tmp_path, 501, str(old), [8], comm='tool')
    (tmp_path/'proc/501/exe').unlink()
    os.symlink(str(old), tmp_path/'proc/501/exe')
    real_stat = os.stat
    def stat(path, *a, **k):
        # Same path text for both, but process 501 runs the new file.
        return real_stat(new if str(path).endswith('/501/exe') else path, *a, **k)
    monkeypatch.setattr(process_network.os, 'stat', stat)
    monkeypatch.setattr(process_network, '_executable_hash',
                        lambda proc, budget, identity: (('b' if proc.name == '501' else 'a') * 64, 'hashed', 0))
    rows = review(tmp_path, uid=UID, now=lambda: NOW)['programs']
    assert [(r['executable'], r['processes'], r['sha256'][0]) for r in sorted(rows, key=lambda r: r['sha256'])] == [
        (str(old), 1, 'a'), (str(old), 1, 'b')]


def test_a_same_size_rewrite_during_hashing_is_changed(tmp_path, monkeypatch):
    binary = hashed_host(tmp_path)
    stamp, original, done = binary.stat(), os.read, []
    def rewriting(fd, n):
        data = original(fd, n)
        if data and not done and os.fstat(fd).st_ino == stamp.st_ino:
            done.append(1)
            binary.write_bytes(b'X' * stamp.st_size)  # same size, then the modification time set back
            os.utime(binary, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
        return data
    monkeypatch.setattr(os, 'read', rewriting)
    shown = review(tmp_path, uid=UID, now=lambda: NOW)['programs'][0]
    assert shown['hash_status'] == 'changed' and shown['sha256'] is None and not process_network._hashes


def test_every_coverage_gap_at_once_stays_within_the_bound(host, monkeypatch):
    for index in range(2):  # two extra namespaces, one beyond the limit
        proc(host, 205 + index, f'/usr/bin/ns{index}', [930 + index])
        namespace(host, 205 + index, 30 + index, [row(('10.88.0.5', 40000), ('198.51.100.20', 443), '01', 930 + index)])
    binary = host/'bin-store'/'tool'  # a real, temporary-folder executable that sorts first and is deferred
    binary.parent.mkdir()
    binary.write_bytes(b'\x7fELF tool')
    # A private --basetemp can live outside /tmp. Keep this synthetic executable
    # in the test's temporary classification without changing production paths.
    monkeypatch.setattr(process_network, 'TEMPORARY', process_network.TEMPORARY + (str(binary.parent)+'/',))
    tcp = (host/'proc/net/tcp').read_text() + ''.join(row(('192.168.1.5', 60000 + i), ('203.0.113.50', 443), '01', 960 + i) for i in range(4))
    (host/'proc/net/tcp').write_text(tcp)
    proc(host, 210, str(binary), [960, 961, 962, 963], comm='tool')
    (host/'proc/2').mkdir()  # a process of this account whose descriptors cannot be listed
    (host/'proc/net/udp6').unlink()
    (host/'proc/net/udp6').mkdir()  # an unreadable table
    entries = sum(1 for name in os.listdir(host/'proc') if name.isdigit())
    for name, value in (('MAX_NAMESPACES', 1), ('MAX_PROGRAMS', 1), ('MAX_HASH_REVIEW', 0), ('MAX_PROC_ENTRIES', entries - 1)):
        monkeypatch.setattr(process_network, name, value)
    result = review(host, uid=UID, now=lambda: NOW)
    assert result['programs'][0]['executable'] == str(binary)
    assert result['programs'][0]['hash_status'] == 'deferred'
    assert len(result['gaps']) == 7 <= process_network.MAX_GAPS, result['gaps']


def test_an_executable_replaced_after_the_scan_is_not_hashed(tmp_path, monkeypatch):
    # The process calls exec (or its PID is reused) between the scan and hashing.
    binary = hashed_host(tmp_path)
    other = tmp_path/'bin-store'/'other'
    other.write_bytes(b'\x7fELF a different program')
    original = process_network.review.__globals__['_executable_hash']
    def swapped(proc, budget, identity):
        (proc/'exe').unlink()
        os.symlink(str(other), proc/'exe')
        return original(proc, budget, identity)
    monkeypatch.setattr(process_network, '_executable_hash', swapped)
    shown = review(tmp_path, uid=UID, now=lambda: NOW)['programs'][0]
    assert shown['executable'] == str(binary) and shown['hash_status'] == 'changed' and shown['sha256'] is None


def test_bytes_read_before_a_failure_count_against_the_budget(tmp_path, monkeypatch):
    first = hashed_host(tmp_path, b'A' * 100)
    second = tmp_path/'bin-store'/'second'
    second.write_bytes(b'B' * 100)
    tables(tmp_path, tcp=[row(('192.168.1.5', 1), ('203.0.113.9', 443), '01', 7),
                          row(('192.168.1.5', 2), ('203.0.113.9', 443), '01', 8)])
    proc(tmp_path, 501, str(second), [8], comm='second')
    original, failing = os.read, second.stat().st_ino  # 'second' sorts, and is hashed, first
    calls = []
    def flaky(fd, n):
        if os.fstat(fd).st_ino == failing:
            calls.append(1)
            if len(calls) > 1:
                raise OSError(5, 'I/O error')
        return original(fd, n)
    monkeypatch.setattr(os, 'read', flaky)
    monkeypatch.setattr(process_network, 'MAX_HASH_REVIEW', 150)
    rows = {r['executable']: r for r in review(tmp_path, uid=UID, now=lambda: NOW)['programs']}
    assert rows[str(second)]['hash_status'] == 'unreadable'
    assert rows[str(first)]['hash_status'] == 'deferred'  # the failed read's 100 bytes were charged


def test_an_exec_between_reading_the_path_and_the_stat_drops_the_row(tmp_path, monkeypatch):
    hashed_host(tmp_path)
    real_readlink, calls = os.readlink, []
    def readlink(path, *a, **k):
        if str(path).endswith('/500/exe'):
            calls.append(1)
            if len(calls) == 2:  # the re-read after the stat sees the new program
                return '/usr/bin/other'
        return real_readlink(path, *a, **k)
    monkeypatch.setattr(process_network.os, 'readlink', readlink)
    result = review(tmp_path, uid=UID, now=lambda: NOW)
    # The old path is never paired with the new file's identity.
    assert result['programs'] == [] and any('exited or could not be read' in gap for gap in result['gaps'])


def test_a_stalled_read_is_bounded_by_time_and_never_stacks_threads(tmp_path, monkeypatch):
    from threading import Event
    import threading
    hashed_host(tmp_path)
    release = Event()
    original = process_network._executable_hash
    def stalled(proc, budget, identity):
        assert release.wait(10)  # a read blocked on a stalled network or FUSE mount
        return original(proc, budget, identity)
    monkeypatch.setattr(process_network, '_executable_hash', stalled)
    monkeypatch.setattr(process_network, 'MAX_HASH_SECONDS', 0.2)
    first = review(tmp_path, uid=UID, now=lambda: NOW)
    assert first['programs'][0]['hash_status'] == 'deferred'
    assert any('hashing limit was reached' in gap for gap in first['gaps'])
    second = review(tmp_path, uid=UID, now=lambda: NOW)
    assert any('an earlier executable read has not finished' in gap for gap in second['gaps'])
    assert sum(1 for t in threading.enumerate() if t.name == 'megalodon-executable-hash') == 1
    release.set()
    process_network._hasher.join(10)
    assert review(tmp_path, uid=UID, now=lambda: NOW)['programs'][0]['hash_status'] == 'hashed'


def test_a_surviving_process_of_the_group_supplies_the_hash(tmp_path, monkeypatch):
    import hashlib
    binary = hashed_host(tmp_path)
    tables(tmp_path, tcp=[row(('192.168.1.5', 1), ('203.0.113.9', 443), '01', 7),
                          row(('192.168.1.5', 2), ('203.0.113.9', 443), '01', 8)])
    proc(tmp_path, 501, str(binary), [8], comm='tool')
    original = process_network._executable_hash
    def first_exited(proc, budget, identity):
        if proc.name == '500':  # the first member exits between the scan and hashing
            return None, 'unreadable', 0
        return original(proc, budget, identity)
    monkeypatch.setattr(process_network, '_executable_hash', first_exited)
    shown = review(tmp_path, uid=UID, now=lambda: NOW)['programs'][0]
    assert shown['processes'] == 2 and shown['hash_status'] == 'hashed'
    assert shown['sha256'] == hashlib.sha256(binary.read_bytes()).hexdigest()


def test_an_allowed_program_is_hashed_past_the_usual_limit_and_up_to_its_own(tmp_path, monkeypatch):
    # A program the owner allowed in the response engine may be larger than the review hashes for everything else.
    binary = hashed_host(tmp_path)
    monkeypatch.setattr(process_network, 'MAX_HASH_FILE', 4)
    assert review(tmp_path, uid=UID, now=lambda: NOW)['programs'][0]['hash_status'] == 'too_large'
    process_network._hashes.clear()
    shown = review(tmp_path, uid=UID, now=lambda: NOW, large={str(binary)})['programs'][0]
    assert shown['hash_status'] == 'hashed' and shown['sha256'] == hashlib.sha256(binary.read_bytes()).hexdigest()
    monkeypatch.setattr(process_network, 'MAX_ALLOWED_HASH_FILE', 4)
    process_network._hashes.clear()
    assert review(tmp_path, uid=UID, now=lambda: NOW, large={str(binary)})['programs'][0]['hash_status'] == 'too_large'


def test_an_allowed_programs_hash_is_kept_by_file_identity_between_reviews(tmp_path, monkeypatch):
    # The response engine runs each review in a new process: what it keeps saves reading a large file every pass.
    binary = hashed_host(tmp_path)
    known = {}
    first = review(tmp_path, uid=UID, now=lambda: NOW, large={str(binary)}, kept_hashes=known)['programs'][0]
    info = binary.stat()
    assert known == {f'{info.st_dev}:{info.st_ino}:{info.st_size}:{info.st_mtime_ns}:{info.st_ctime_ns}':
                     first['sha256']}
    process_network._hashes.clear()                                    # as in a new process
    reads = []
    original = hashlib.sha256
    monkeypatch.setattr(process_network.hashlib, 'sha256', lambda *a: reads.append(1) or original(*a))
    again = review(tmp_path, uid=UID, now=lambda: NOW, large={str(binary)}, kept_hashes=known)['programs'][0]
    assert (again['hash_status'], again['sha256'], reads) == ('hashed', first['sha256'], [])
    stamp = binary.stat()
    binary.write_bytes(b'\x7fELF a sneakier program')                   # rewritten, modification time set back
    os.utime(binary, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
    changed = review(tmp_path, uid=UID, now=lambda: NOW, large={str(binary)}, kept_hashes=known)['programs'][0]
    assert changed['sha256'] == original(binary.read_bytes()).hexdigest() != first['sha256']
    now_info = binary.stat()
    assert known == {f'{now_info.st_dev}:{now_info.st_ino}:{now_info.st_size}:{now_info.st_mtime_ns}:'
                     f'{now_info.st_ctime_ns}': changed['sha256']}, 'the replaced file is no longer kept'


def test_a_kept_hash_is_not_used_for_a_program_that_is_not_allowed(tmp_path):
    binary = hashed_host(tmp_path)
    info = binary.stat()
    known = {f'{info.st_dev}:{info.st_ino}:{info.st_size}:{info.st_mtime_ns}:{info.st_ctime_ns}': 'f' * 64}
    shown = review(tmp_path, uid=UID, now=lambda: NOW, kept_hashes=known)['programs'][0]
    assert shown['sha256'] == hashlib.sha256(binary.read_bytes()).hexdigest(), 'read, not taken from what was kept'
    assert known == {}, 'no allowed file is running, so nothing is kept'


def test_an_allowed_program_is_hashed_before_the_read_budget_runs_out(tmp_path, monkeypatch):
    # Hashed first: another program taking the budget never leaves the allowed one for a later review.
    store = tmp_path/'bin-store'
    store.mkdir()
    other, allowed = store/'other', store/'allowed'
    other.write_bytes(b'\x7fELF ' + b'o' * 40)
    allowed.write_bytes(b'\x7fELF ' + b'a' * 40)
    tables(tmp_path, tcp=[row(('192.168.1.5', 1), ('203.0.113.9', 443), '01', 7),
                          row(('192.168.1.5', 2), ('203.0.113.9', 443), '01', 8),
                          row(('192.168.1.5', 3), ('203.0.113.9', 443), '01', 9)])
    proc(tmp_path, 500, str(other), [7, 8], comm='other')       # more sockets: listed, and so hashed, first otherwise
    proc(tmp_path, 501, str(allowed), [9], comm='allowed')
    monkeypatch.setattr(process_network, 'MAX_HASH_REVIEW', 50)  # room for one of the two
    rows = {r['executable']: r['hash_status'] for r in review(tmp_path, uid=UID, now=lambda: NOW)['programs']}
    assert rows == {str(other): 'hashed', str(allowed): 'deferred'}, 'without the allow list, in the listed order'
    process_network._hashes.clear()
    rows = {r['executable']: r['hash_status']
            for r in review(tmp_path, uid=UID, now=lambda: NOW, large={str(allowed)})['programs']}
    assert rows == {str(other): 'deferred', str(allowed): 'hashed'}


def test_an_allowed_program_is_no_larger_than_one_review_reads(tmp_path, monkeypatch):
    # A file larger than the read budget is deferred on every review: an allowed one can be no larger than that.
    binary = hashed_host(tmp_path, b'\x7fELF ' + b'x' * 55)                 # 60 bytes
    monkeypatch.setattr(process_network, 'MAX_HASH_FILE', 4)
    monkeypatch.setattr(process_network, 'MAX_ALLOWED_HASH_FILE', 100)
    monkeypatch.setattr(process_network, 'MAX_HASH_REVIEW', 50)
    assert process_network.allowed_hash_limit() == 50
    assert review(tmp_path, uid=UID, now=lambda: NOW, large={str(binary)})['programs'][0]['hash_status'] == 'too_large'
    monkeypatch.setattr(process_network, 'MAX_HASH_REVIEW', 60)
    process_network._hashes.clear()
    assert review(tmp_path, uid=UID, now=lambda: NOW, large={str(binary)})['programs'][0]['hash_status'] == 'hashed'
    assert process_network.MAX_ALLOWED_HASH_FILE <= 100 and \
        process_network.allowed_hash_limit() == 60


def test_the_allowed_limit_fits_the_read_budget_as_shipped():
    assert process_network.MAX_HASH_FILE < process_network.MAX_ALLOWED_HASH_FILE <= process_network.MAX_HASH_REVIEW


def test_only_the_hashes_of_allowed_files_now_running_are_kept(tmp_path):
    binary = hashed_host(tmp_path)
    info = binary.stat()
    key = f'{info.st_dev}:{info.st_ino}:{info.st_size}:{info.st_mtime_ns}:{info.st_ctime_ns}'
    digest = hashlib.sha256(binary.read_bytes()).hexdigest()
    known = {key: digest, **{f'0:{i}:1:1:1': 'f' * 64 for i in range(31)}}
    review(tmp_path, uid=UID, now=lambda: NOW, large={str(binary)}, kept_hashes=known)
    assert known == {key: digest}


def test_an_allowed_program_is_read_once_across_passes_that_save_their_state_sorted(tmp_path, monkeypatch):
    """The engine saves its state with sorted keys, so the next pass reads the kept hashes in another order: what is
    kept must not depend on it. Through the engine and this review, with 31 obsolete identities that sort after the
    running one, the running file is read once over four passes."""
    from datetime import datetime, timezone
    from megalodon import response_engine
    binary = hashed_host(tmp_path)
    response_engine.allow_process(str(binary), 'PIPED_TO_SHELL', path=tmp_path/'allow.json')
    response_engine.write_default_policy(tmp_path/'p.toml')
    base = response_engine.load_policy(tmp_path/'p.toml')
    policy = response_engine.Policy(**{**base.__dict__, 'sources': {
        'audit_db': '', 'process_review': True, 'ancestry_allow_file': '', 'rootkit_check': False,
        'credential_allow_file': '', 'logins_manifest': '', 'process_allow_file': str(tmp_path/'allow.json')}})
    reads = []
    original = hashlib.sha256
    monkeypatch.setattr(process_network.hashlib, 'sha256', lambda *a: reads.append(1) or original(*a))
    state = {'program_hashes': {f'9:{i}:1:1:1': 'f' * 64 for i in range(31)}}
    for _ in range(4):
        process_network._hashes.clear()                             # each pass is a new process
        response_engine.collect(policy, state, datetime(2026, 11, 30, tzinfo=timezone.utc), root=tmp_path)
        state = json.loads(json.dumps(state, sort_keys=True))        # as `run` saves it and the next pass reads it
    assert len(reads) == 1 and len(state['program_hashes']) == 1


def _appimage_proc(tmp_path, image, *, mount="/tmp/.mount_QIDIStGGGBeh", kind=None, environ=None):
    """A process as /proc shows QIDI Studio's: its program in the runtime's mount of the AppImage file."""
    proc = tmp_path / "proc" / "2781998"
    proc.mkdir(parents=True)
    (proc / "exe").symlink_to(f"{mount}/bin/qidi-studio")
    name = Path(image).name
    (proc / "mountinfo").write_text(
        "48 1 259:2 / / rw,relatime shared:1 - ext4 /dev/nvme0n1p5 rw\n"
        f"1421 48 0:403 / {mount} ro,nosuid,nodev,relatime shared:6315 - {kind or 'fuse.' + name} {name} "
        "ro,user_id=1000,group_id=1000\n")
    (proc / "environ").write_bytes(environ if environ is not None else
                                   b"ARGV0=" + str(image).encode() + b"\0APPDIR=" + mount.encode()
                                   + b"\0APPIMAGE=" + str(image).encode() + b"\0HOME=/home/u\0")
    (proc / "cmdline").write_bytes(f"{mount}/bin/qidi-studio\0".encode())
    return proc


def test_an_appimage_s_program_is_named_by_its_file_not_its_new_mount_folder(tmp_path):
    from megalodon import egress_watch, listener_watch
    image = tmp_path / "Downloads" / "QIDIStudio_v02.07.02.73_Ubuntu24.AppImage"
    image.parent.mkdir()
    image.write_bytes(b"\x7fELF")
    proc = _appimage_proc(tmp_path, image)
    named = f"{image}/bin/qidi-studio"
    assert pn.appimage(proc, "/tmp/.mount_QIDIStGGGBeh/bin/qidi-studio") == named
    assert egress_watch._proc_info(proc)["path"] == named, "the same program on every start"
    assert listener_watch._program(proc)["path"] == named
    assert pn.appimage(proc, "/tmp/x/bin/qidi-studio") is None, "not an AppImage's mount folder"
    assert pn.appimage(proc, "/usr/bin/true") is None


@pytest.mark.parametrize("case", ["other mount", "other type", "no APPIMAGE", "no file", "relative"])
def test_only_the_runtime_s_own_mount_of_an_existing_file_names_an_appimage(tmp_path, case):
    image = tmp_path / "App.AppImage"
    image.write_bytes(b"\x7fELF")
    kw = {"other mount": dict(mount="/tmp/.mount_Other1"), "other type": dict(kind="fuse.sshfs"),
          "no APPIMAGE": dict(environ=b"HOME=/home/u\0"), "no file": {},
          "relative": dict(environ=b"APPIMAGE=App.AppImage\0")}[case]
    proc = _appimage_proc(tmp_path, image, **kw)
    if case == "no file":
        image.unlink()
    # The program runs from /tmp/.mount_QIDIStGGGBeh: only that folder's mount counts.
    assert pn.appimage(proc, "/tmp/.mount_QIDIStGGGBeh/bin/qidi-studio") is None
