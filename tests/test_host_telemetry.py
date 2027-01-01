"""Counter semantics and HTTP boundary of automatic, account-free PC telemetry."""
from http.client import HTTPConnection
from http.server import ThreadingHTTPServer
from fractions import Fraction
import json
import os
import random
from threading import Thread

import pytest

from megalodon.dashboard import DashboardHandler
from megalodon.host_telemetry import HostTelemetry, MAX_HISTORY


def write_proc(root, *, total=1000, idle=800, ticks=10, received=100, sent=50, start=100):
    root.mkdir(exist_ok=True)
    (root / 'net').mkdir(exist_ok=True)
    (root / 'stat').write_text(f'cpu {total-idle} 0 0 {idle} 0 0 0 0 0 0\n')
    (root / 'meminfo').write_text('MemTotal: 1000000 kB\nMemAvailable: 600000 kB\n')
    (root / 'net/dev').write_text('header\nheader\n eth0: ' + ' '.join(map(str, [received, 5, 0, 1, 0, 0, 0, 0, sent, 3, 0, 0, 0, 0, 0, 0])) + '\n')
    for table in ['tcp', 'tcp6', 'udp', 'udp6']:
        (root / 'net' / table).write_text('header\n')
    # localhost -> 192.0.2.1, one established connection (documentation IP).
    (root / 'net/tcp').write_text('header\n 0: 0100007F:1000 010200C0:01BB 01 0 0 0 0\n')
    process(root, 42, 'python', ticks, start=start)


def process(root, pid, name, ticks, start=100, parent=1, io=True):
    directory = root / str(pid)
    directory.mkdir(exist_ok=True)
    fields = ['S'] + ['0'] * 22
    fields[1], fields[11], fields[19], fields[21] = str(parent), str(ticks), str(start), '100'
    (directory / 'stat').write_text(f'{pid} ({name}) ' + ' '.join(fields))
    (directory / 'cmdline').write_bytes(b'python\0-m\0megalodon\0hud\0')
    if io:
        (directory / 'io').write_text(f'read_bytes: {ticks * 100}\nwrite_bytes: {ticks * 10}\n')


def test_counter_deltas_and_qualified_scope(tmp_path):
    root = tmp_path / 'proc'
    write_proc(root)
    sampler = HostTelemetry(root, own_pid=42)
    first = sampler.sample(10)
    assert first['status'] == 'warming'
    assert first['suite']['cpu_percent'] is None
    assert first['network']['interfaces'][0]['rx_bps'] is None
    assert first['system']['memory_percent'] == 40
    write_proc(root, total=1200, idle=900, ticks=30, received=600, sent=250)
    second = sampler.sample(12)
    assert second['status'] == 'ready'
    assert second['system']['cpu_percent'] == 50
    assert second['suite']['cpu_percent'] == 10  # total machine ticks, not one core
    assert second['suite']['rss_bytes'] == 100 * os.sysconf('SC_PAGE_SIZE')
    assert second['network']['interfaces'][0]['rx_bps'] == 250
    assert second['network']['interfaces'][0]['tx_bps'] == 100
    assert second['apps'][0]['read_bps'] == 1000
    assert second['sockets']['tcp'] == 1
    assert second['sockets']['remote_peers'] == [{'address': '192.0.2.1', 'connections': 1}]
    # HTTP projection includes neither process IDs, arguments nor filesystem paths.
    serialized = json.dumps(second)
    assert 'cmdline' not in serialized and str(root) not in serialized and '"pid"' not in serialized


def test_pid_reuse_resets_process_rates_and_network_reset_is_gap(tmp_path):
    root = tmp_path / 'proc'
    write_proc(root)
    sampler = HostTelemetry(root, own_pid=42)
    sampler.sample(10)
    write_proc(root, total=1200, idle=900, ticks=40, received=2, start=200)
    value = sampler.sample(12)
    assert value['suite']['cpu_percent'] is None
    assert value['apps'][0]['read_bps'] is None
    assert value['network']['interfaces'][0]['rx_bps'] is None
    # Resume after suspension does not average an unobserved period into Live.
    value = sampler.sample(100)
    assert value['system']['cpu_percent'] is None
    assert value['network']['interfaces'][0]['tx_bps'] is None


def test_app_buckets_are_disjoint_and_missing_io_is_not_zero(tmp_path):
    root = tmp_path / 'proc'
    write_proc(root)
    process(root, 50, 'nmap', 5, parent=42, io=False)
    process(root, 60, 'python3', 5, parent=42, io=False)
    (root / '60/cmdline').write_bytes(b'python3\0-c\0worker\0')
    process(root, 70, 'chrome', 5, parent=42)
    process(root, 80, 'python3', 5, parent=70)
    (root / '80/cmdline').write_bytes(b'python3\0-c\0unrelated\0')
    sampler = HostTelemetry(root, own_pid=42)
    sampler.sample(10)
    write_proc(root, total=1200, idle=900, ticks=30)
    value = sampler.sample(12)
    assert value['suite']['process_count'] == 3
    apps = {a['id']: a for a in value['apps']}
    assert apps['core']['process_count'] == 2
    assert apps['nmap']['process_count'] == 1
    assert apps['nmap']['read_bps'] is None
    assert apps['core']['io_status'] == 'unavailable'


def test_partial_process_visibility_and_unavailable_socket_table(tmp_path):
    root = tmp_path / 'proc'
    write_proc(root)
    process(root, 50, 'nmap', 5)
    (root / '50/stat').write_text('malformed counter')
    sampler = HostTelemetry(root, own_pid=42)
    sampler.sample(10)
    write_proc(root, total=1200, idle=900)
    (root / 'net/if_inet6').write_text('')  # IPv6 is enabled, so a missing v6 table is a read failure.
    (root / 'net/udp6').unlink()
    value = sampler.sample(12)
    assert value['status'] == 'partial'
    assert value['coverage']['processes'] == 'partial'
    assert value['sockets']['tcp'] is None
    assert value['sockets']['status'] == 'unavailable'



def test_ipv6_disabled_host_counts_absent_v6_tables_as_zero(tmp_path):
    root = tmp_path / 'proc'
    write_proc(root)
    sampler = HostTelemetry(root, own_pid=42)
    sampler.sample(10)
    write_proc(root, total=1200, idle=900)
    (root / 'net/tcp6').unlink()
    (root / 'net/udp6').unlink()
    value = sampler.sample(12)
    assert value['sockets']['status'] == 'ready' and value['sockets']['tcp'] == 1 and value['sockets']['udp'] == 0
    (root / 'sys/net/ipv6').mkdir(parents=True)  # stack present: absence is no longer a measured zero
    assert sampler.sample(14)['sockets'] == {'status': 'unavailable', 'tcp': None, 'udp': None, 'established': None,
                                              'listening': None, 'time_wait': None, 'remote_peers': []}


@pytest.mark.parametrize('missing', ['tcp6', 'udp6'])
def test_one_readable_v6_table_proves_ipv6_so_its_missing_sibling_is_unavailable(tmp_path, missing):
    # A container can expose selected procfs entries without the IPv6 markers.
    root = tmp_path / 'proc'
    write_proc(root)
    sampler = HostTelemetry(root, own_pid=42)
    sampler.sample(10)
    write_proc(root, total=1200, idle=900)
    (root / 'net' / missing).unlink()
    assert not (root / 'net/if_inet6').exists() and not (root / 'sys/net/ipv6').exists()
    assert sampler.sample(12)['sockets']['status'] == 'unavailable'


def test_remote_peers_merge_ipv4_mapped_and_exclude_loopback(tmp_path):
    root = tmp_path / 'proc'
    write_proc(root)
    # 192.0.2.1 over IPv4 and dual-stack (::ffff:192.0.2.1); HUD loopback sockets in both families.
    (root / 'net/tcp').write_text('header\n 0: 0100007F:1000 010200C0:01BB 01 0 0 0 0\n'
                                  ' 1: 0100007F:1F90 0100007F:D000 01 0 0 0 0\n')
    (root / 'net/tcp6').write_text('header\n 0: 00000000000000000000000001000000:0016 0000000000000000FFFF0000010200C0:D431 01 0 0 0 0\n'
                                   ' 1: 00000000000000000000000001000000:1F90 00000000000000000000000001000000:D001 01 0 0 0 0\n'
                                   ' 2: 00000000000000000000000001000000:1F90 0000000000000000FFFF00000100007F:D002 01 0 0 0 0\n')
    value = HostTelemetry(root, own_pid=42).sample(10)
    assert value['sockets']['tcp'] == 5
    assert value['sockets']['remote_peers'] == [{'address': '192.0.2.1', 'connections': 2}]


def test_truncated_comm_and_long_argv_keep_process_coverage(tmp_path):
    root = tmp_path / 'proc'
    write_proc(root)
    process(root, 60, 'python3', 5, parent=1)
    process(root, 61, 'x', 5, parent=1)
    # The kernel cuts comm at 15 bytes, which can split a UTF-8 sequence.
    (root / '61/stat').write_bytes((root / '61/stat').read_bytes().replace(b'(x)', b'(Dropbox\xe5\x90\x8c\xe6\xad\xa5\xe5\x8a)'))
    (root / '60/cmdline').write_bytes(b'python3\0-m\0megalodon\0hud\0' + b'--x\0' * 4096)
    value = HostTelemetry(root, own_pid=42).sample(10)
    assert value['coverage']['processes'] == 'complete'
    assert value['suite']['rss_bytes'] == 2 * 100 * os.sysconf('SC_PAGE_SIZE')  # long argv is still classified


def test_history_bound_and_snapshot_isolation(tmp_path, monkeypatch):
    from datetime import datetime, timedelta, timezone
    import megalodon.host_telemetry as module
    wall = [datetime(2026, 10, 16, 12, tzinfo=timezone.utc)]

    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            # Real samples are two seconds apart; the HUD refuses equal stamps.
            wall[0] += timedelta(seconds=2)
            return wall[0]

    monkeypatch.setattr(module, 'datetime', Clock)
    root = tmp_path / 'proc'
    write_proc(root)
    sampler = HostTelemetry(root, own_pid=42)
    for index in range(MAX_HISTORY + 2):
        sampler.sample(10 + index * 2)
    assert len(sampler.snapshot()['history']) == MAX_HISTORY
    value = sampler.snapshot()
    value['history'].clear()
    assert len(sampler.snapshot()['history']) == MAX_HISTORY


def test_worker_publishes_without_copying_unused_history(tmp_path, monkeypatch):
    import megalodon.host_telemetry as module

    root = tmp_path / 'proc'
    write_proc(root)
    sampler = HostTelemetry(root, own_pid=42)
    with monkeypatch.context() as patch:
        patch.setattr(module, 'deepcopy', lambda _: pytest.fail('unused worker copy'))
        patch.setattr(sampler._stop, 'wait', lambda _: sampler._stop.set())
        sampler._run()
    assert len(sampler.snapshot()['history']) == 1
    result = sampler.sample()
    result['history'][0]['interfaces'].clear()
    assert sampler.snapshot()['history'][0]['interfaces']


def test_failed_sampler_clears_readings_and_can_stop(tmp_path):
    sampler = HostTelemetry(tmp_path / 'missing')
    sampler.start()
    sampler.stop()
    assert sampler.snapshot()['status'] == 'unavailable'
    assert sampler.snapshot()['system'] == {}
    assert not sampler._thread.is_alive()


def test_http_requires_local_host_header_and_no_query(tmp_path):
    root = tmp_path / 'proc'
    write_proc(root)
    sampler = HostTelemetry(root, own_pid=42)
    sampler.sample(10)
    handler = type('TestHostTelemetry', (DashboardHandler,), {'host_telemetry': sampler})
    server = ThreadingHTTPServer(('127.0.0.1', 0), handler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        def get(path, headers):
            connection = HTTPConnection(*server.server_address)
            connection.request('GET', path, headers=headers)
            response = connection.getresponse()
            result = response.status, response.read()
            connection.close()
            return result
        assert get('/api/host-telemetry', {})[0] == 403
        assert get('/api/host-telemetry?target=x', {'X-Megalodon-Check': '1'})[0] == 400
        assert get('/api/host-telemetry', {'Host': 'evil.example', 'X-Megalodon-Check': '1'})[0] == 400
        status, body = get('/api/host-telemetry', {'X-Megalodon-Check': '1'})
        assert status == 200 and json.loads(body)['schema'] == 'megalodon-host-telemetry-v1'
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def test_summed_process_cpu_above_the_machine_total_is_unmeasured(tmp_path):
    root = tmp_path / 'proc'
    write_proc(root)
    process(root, 43, 'python', 10, parent=42)
    sampler = HostTelemetry(root, own_pid=42)
    sampler.sample(10)
    # /proc/stat is read before each process: two processes can each report
    # most of a 200-tick interval, summing past 100 % of the machine.
    write_proc(root, total=1200, idle=800, ticks=111)
    process(root, 43, 'python', 110, parent=42)
    value = sampler.sample(12)
    assert value['system']['cpu_percent'] == 100
    assert value['suite']['cpu_percent'] is None
    assert all(app['cpu_percent'] is None or app['cpu_percent'] <= 100 for app in value['apps'])


@pytest.mark.parametrize('buckets', [(6, 0, 0), (0, 6, 0), (2, 2, 2)])
def test_cpu_totals_round_once_after_summing_integer_ticks(tmp_path, buckets):
    root = tmp_path / 'proc'
    write_proc(root)
    names = [name for name, count in zip(('python', 'nmap', 'zeek'), buckets, strict=True)
             for _ in range(count)]
    for pid, name in enumerate(names, 50):
        process(root, pid, name, 10)
    sampler = HostTelemetry(root, own_pid=42)
    sampler.sample(10)
    write_proc(root, total=1006, idle=800)
    for pid, name in enumerate(names, 50):
        process(root, pid, name, 11)
    value = sampler.sample(12)
    apps = {app['id']: app for app in value['apps']}
    assert value['suite']['cpu_percent'] == 100
    for app, count in zip(('core', 'nmap', 'zeek'), buckets, strict=True):
        assert apps[app]['cpu_percent'] == round(100 * count / 6, 3)


@pytest.mark.parametrize('names', [('nmap', 'nmap'), ('nmap', 'zeek')])
def test_cpu_overrun_cannot_be_hidden_by_individual_rounding(tmp_path, names):
    root = tmp_path / 'proc'
    write_proc(root)
    for pid, name in enumerate(names, 50):
        process(root, pid, name, 10)
    sampler = HostTelemetry(root, own_pid=42)
    sampler.sample(10)
    write_proc(root, total=251000, idle=800)
    for pid, (name, ticks) in enumerate(zip(names, (125000, 125001), strict=False), 50):
        process(root, pid, name, 10 + ticks)
    value = sampler.sample(12)
    assert value['suite']['cpu_percent'] is None
    if names[0] == names[1]:
        assert next(app for app in value['apps'] if app['id'] == names[0])['cpu_percent'] is None
    else:
        assert all(app['cpu_percent'] == 50 for app in value['apps'] if app['id'] in names)


def test_cpu_partitioning_matches_fraction_oracle(tmp_path, monkeypatch):
    root = tmp_path / 'proc'
    write_proc(root)
    rng = random.Random(20261111)
    for case in range(48):
        total = rng.randint(100, 1_000_000)
        excess = (-1, 0, 1)[case % 3]
        cuts = [0] + sorted(rng.randrange(total) for _ in range(7)) + [total + excess]
        deltas = [right - left for left, right in zip(cuts, cuts[1:], strict=False)]
        buckets = [rng.choice(('core', 'nmap', 'zeek')) for _ in deltas]
        processes = [{pid: dict(app=app, start=100, ticks=0, rss=0, io=(0, 0))
                      for pid, app in enumerate(buckets, 50)}]
        sampler = HostTelemetry(root, own_pid=42)
        monkeypatch.setattr(sampler, '_processes', lambda: (processes[0], True))
        write_proc(root)
        sampler.sample(10)
        processes[0] = {pid: dict(item, ticks=delta)
                        for (pid, item), delta in zip(processes[0].items(), deltas, strict=True)}
        write_proc(root, total=1000 + total, idle=800)
        value = sampler.sample(12)
        expected = None if excess > 0 else round(float(Fraction(100 * sum(deltas), total)), 3)
        assert value['suite']['cpu_percent'] == expected, case
        for app in value['apps']:
            count = sum(delta for bucket, delta in zip(buckets, deltas, strict=True) if bucket == app['id'])
            expected = None if count > total else round(float(Fraction(100 * count, total)), 3)
            assert app['cpu_percent'] == expected, (case, app['id'])


def test_wall_clock_step_back_restarts_ordered_history(tmp_path, monkeypatch):
    from datetime import datetime, timedelta, timezone
    import megalodon.host_telemetry as module
    wall = [datetime(2026, 10, 16, 12, tzinfo=timezone.utc)]

    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return wall[0]

    monkeypatch.setattr(module, 'datetime', Clock)
    root = tmp_path / 'proc'
    write_proc(root)
    sampler = HostTelemetry(root, own_pid=42)
    sampler.sample(10)
    wall[0] -= timedelta(seconds=30)
    write_proc(root, total=1200, idle=900, ticks=30)
    history = [point['observed_at'] for point in sampler.sample(12)['history']]
    assert history == ['2026-10-16T11:59:30.000Z']


def test_an_omitted_interface_name_makes_network_coverage_partial(tmp_path):
    root = tmp_path / 'proc'

    def counters(received):
        row = lambda name, value: f' {name}: ' + ' '.join(map(str, [value, 5, 0, 1, 0, 0, 0, 0, 50, 3, 0, 0, 0, 0, 0, 0]))
        (root / 'net/dev').write_text('h\nh\n' + row('eth0', received) + '\n' + row('wg+home', received) + '\n')

    write_proc(root)
    counters(100)
    sampler = HostTelemetry(root, own_pid=42)
    sampler.sample(10)
    write_proc(root, total=1200, idle=900, ticks=30)
    counters(600)
    value = sampler.sample(12)
    assert [row['name'] for row in value['network']['interfaces']] == ['eth0']
    assert value['network']['status'] == 'partial' and value['status'] == 'partial'



def test_socket_label_reuse_is_bounded_to_a_reading(tmp_path, monkeypatch):
    from megalodon import host_telemetry as host

    write_proc(tmp_path)
    original = host._address
    calls = []

    def counted(raw):
        calls.append(raw)
        return original(raw)

    monkeypatch.setattr(host, "_address", counted)
    row = ' 0: 0100007F:1000 010200C0:01BB 01 0 0 0 0\n'
    (tmp_path / 'net/tcp').write_text('header\n' + row * 100)
    (tmp_path / 'net/udp').write_text('header\n' + row)
    expected = [{'address': '192.0.2.1', 'connections': 101}]
    for i in (1, 2):
        value = host._sockets(tmp_path)
        assert value['remote_peers'] == expected and value['established'] == 100 and value['udp'] == 1
        assert len(calls) == i

    # A frequent peer beyond the label limit still contributes every observation.
    distinct = ''.join(row.replace('010200C0', f'{i:04X}00C0') for i in range(1, 257))
    (tmp_path / 'net/tcp').write_text('header\n' + distinct + row * 12)
    value = host._sockets(tmp_path)
    assert value['tcp'] == 268 and value['remote_peers'][0]['connections'] == 13


@pytest.mark.parametrize('bad', ['', '   \n', 'header\nshort\n', 'header\n' + ' 0: 0100007F:1000 00000000:0000 07\n' * 10001],
                         ids=['empty', 'blank', 'malformed', 'too-many'])
def test_socket_table_failure_withholds_totals_then_recovers(tmp_path, bad):
    write_proc(tmp_path)
    sampler = HostTelemetry(tmp_path, own_pid=42)
    sampler.sample(10)
    write_proc(tmp_path, total=1200, idle=900)
    (tmp_path / 'net/udp').write_text(bad)
    failed = sampler.sample(12)
    assert failed['status'] == 'partial'
    assert failed['sockets']['status'] == 'unavailable' and failed['sockets']['tcp'] is None
    assert failed['sockets']['remote_peers'] == []
    write_proc(tmp_path, total=1400, idle=1000)
    assert sampler.sample(14)['sockets']['tcp'] == 1


@pytest.mark.parametrize("case", ["empty", "headers", "duplicate", "reset", "replace", "remove"])
def test_network_quality_requires_a_comparable_interval(tmp_path, case):
    root = tmp_path / "proc"
    table = root / "net/dev"
    write_proc(root)
    if case == "remove":
        table.write_text(table.read_text() + table.read_text().splitlines(True)[2].replace("eth0", "eth1"))
    sampler = HostTelemetry(root, own_pid=42)
    sampler.sample(10)
    write_proc(root, total=1200, idle=900, received=1 if case == "reset" else 200, sent=100)
    normal = table.read_text()
    if case == "empty":
        table.write_text("")
    elif case == "headers":
        table.write_text("header\\nheader\\n")
    elif case == "duplicate":
        table.write_text(normal + normal.splitlines(True)[2])
    elif case == "replace":
        table.write_text(normal.replace("eth0", "eth1"))
    value = sampler.sample(12)
    missing = case in {"empty", "headers", "duplicate"}
    expected = "unavailable" if missing else "partial"
    assert value["status"] == "partial"
    assert value["network"]["status"] == value["coverage"]["network"] == expected
    rows = value["network"]["interfaces"]
    if missing:
        assert rows == []
    else:
        assert rows[0]["rx_bps"] == (50 if case == "remove" else None)
        assert rows[0]["tx_bps"] == (None if case == "replace" else 25)
    write_proc(root, total=1400, idle=1000, received=300, sent=100)
    recovered = sampler.sample(14)
    if missing or case == "replace":
        assert recovered["network"]["status"] == "partial"
        assert recovered["network"]["interfaces"][0]["rx_bps"] is None
    write_proc(root, total=1600, idle=1100, received=400, sent=100)
    final = sampler.sample(16)
    assert final["status"] == final["network"]["status"] == "ready"
    assert final["network"]["interfaces"][0]["rx_bps"] == 50
