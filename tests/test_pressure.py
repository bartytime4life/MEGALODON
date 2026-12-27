"""`megalodon pressure check` (megalodon/pressure.py), on made-up counter files."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import stat

import pytest

from megalodon import advisor, cli, pressure

NOW = datetime(2026, 12, 27, 12, 0, tzinfo=timezone.utc)
FIELDS = ("SyncookiesSent", "ListenOverflows", "ListenDrops", "TCPReqQFullDrop")


def run(argv):
    with pytest.raises(SystemExit) as stopped:
        cli.entry(argv)
    return stopped.value.code


@pytest.fixture
def host(tmp_path):
    root, state = tmp_path / "root", tmp_path / "state" / "pressure.json"
    (root / "proc/net").mkdir(parents=True)
    (root / "proc/sys/kernel/random").mkdir(parents=True)

    class Host:
        path = state

        def set(self, tcp=(0, 0, 0, 0), udp=0, cpu=(0, 0), boot="b1", fields=FIELDS):
            (root / "proc/net/netstat").write_text(
                f"TcpExt: {' '.join(fields)}\nTcpExt: {' '.join(map(str, tcp))}\nIpExt: InOctets\nIpExt: 5\n")
            (root / "proc/net/snmp").write_text(f"Ip: A B\nIp: 1 -1\nUdp: InDatagrams RcvbufErrors\nUdp: 9 {udp}\n")
            (root / "proc/net/softnet_stat").write_text("".join(f"000000ff {n:08x} 00000000\n" for n in cpu))
            (root / "proc/sys/kernel/random/boot_id").write_text(boot + "\n")

        def check(self, minutes=0, **how):
            return pressure.check(state, root=str(root), now=NOW + timedelta(minutes=minutes), **how)
    machine = Host()
    machine.root = root
    machine.set()
    return machine


def test_the_first_run_only_writes_down_where_the_counters_stand(host):
    host.set((9_000_000, 5000, 5000, 0), 70_000, (90_000, 1))
    result = host.check()
    assert result["findings"] == [] and result["rose"] == {} and "First run" in result["note"]
    assert result["counters"]["cpu_queue_drops"] == 90_001
    assert stat.S_IMODE(host.path.stat().st_mode) == 0o600


@pytest.mark.parametrize("now, rule, severity", [
    (dict(tcp=(1000, 0, 0, 0)), "PRESSURE_SYN_QUEUE", "MEDIUM"),
    (dict(tcp=(400, 0, 0, 600)), "PRESSURE_SYN_QUEUE", "MEDIUM"),
    (dict(tcp=(0, 100, 100, 0)), "PRESSURE_ACCEPT_QUEUE", "MEDIUM"),
    (dict(udp=10_000), "PRESSURE_UDP_DROPPED", "LOW"),
    (dict(cpu=(5000, 5000)), "PRESSURE_CPU_DROPPED", "LOW")])
def test_what_rose_is_named(host, now, rule, severity):
    host.check()
    host.set(**now)
    [found] = host.check(5)["findings"]
    assert (found["rule_id"], found["severity"], found["seconds"]) == (rule, severity, 300)
    assert found["detail"] and found["action"] and rule in advisor.SIGNS
    assert host.check(10)["findings"] == []


def test_a_small_rise_is_shown_without_a_finding(host):
    host.check()
    host.set((999, 99, 5000, 0), 9999, (9999, 0))
    result = host.check(1)
    assert result["findings"] == [] and result["rose"]["syn_cookies_sent"] == 999


def test_no_record_compares_with_the_same_run_again(host):
    host.check()
    host.set((0, 500, 500, 0))
    assert len(host.check(1, record=False)["findings"]) == len(host.check(2, record=False)["findings"]) == 1


@pytest.mark.parametrize("later", [dict(boot="b2", tcp=(5000, 0, 0, 0)), dict(tcp=(1, 5000, 0, 0))])
def test_counters_that_began_again_are_not_compared(host, later):
    host.set((10, 10, 10, 10))
    host.check()
    host.set(**later)
    result = host.check(1)
    assert result["findings"] == [] and result["compared_with"] is None and "began again" in result["note"]
    host.set(**{**later, "tcp": (9000, 9000, 0, 0)})
    assert host.check(2)["findings"]


def test_what_cannot_be_read_is_a_gap_and_not_a_zero(host):
    host.set((5, 5, 5), fields=FIELDS[:3])
    (host.root / "proc/net/softnet_stat").unlink()
    result = host.check()
    assert "syn_queue_dropped" not in result["counters"] and "cpu_queue_drops" not in result["counters"]
    assert len(result["gaps"]) == 2
    host.set((5, 5, 5, 900_000))                    # known from now on: not a rise
    assert host.check(1)["findings"] == []
    for name in ("netstat", "snmp", "softnet_stat"):
        (host.root / "proc/net" / name).unlink()
    with pytest.raises(pressure.PressureError, match="no counters"):
        host.check(2)


@pytest.mark.parametrize("text", ["", "[]", "{}", '{"schema":"megalodon-pressure-state-v1","counters":{"x":1}}', "[" * 5000,
                                  '{"schema":"megalodon-pressure-state-v1","counters":{},"at":"2026-12-27","boot_id":1,'
                                  '"namespace":1}'])
def test_a_damaged_record_is_refused_and_kept(host, text):
    host.path.parent.mkdir()
    host.path.write_text(text)
    host.path.chmod(0o600)
    with pytest.raises(pressure.PressureError, match="remove it"):
        host.check()
    assert host.path.read_text() == text


def test_a_record_others_can_read_or_a_link_is_refused(host, tmp_path):
    host.check()
    host.path.chmod(0o644)
    with pytest.raises(pressure.PressureError, match="mode-600"):
        host.check()
    host.path.unlink()
    host.path.symlink_to(tmp_path / "elsewhere")
    with pytest.raises(pressure.PressureError):
        host.check()


def test_the_command(tmp_path, capsys, monkeypatch):
    state = str(tmp_path / "p.json")
    monkeypatch.setattr(pressure, "counters", lambda root="/": ({"accept_queue_overflows": 5}, []))
    assert run(["pressure", "check", "--state", state]) == 0
    monkeypatch.setattr(pressure, "counters", lambda root="/": ({"accept_queue_overflows": 500}, []))
    capsys.readouterr()
    assert run(["pressure", "check", "--state", state]) == 1
    assert json.loads(capsys.readouterr().out)["findings"][0]["rule_id"] == "PRESSURE_ACCEPT_QUEUE"
    (tmp_path / "p.json").write_text("x")
    assert run(["pressure", "check", "--state", state]) == 2
    assert "Traceback" not in capsys.readouterr().err
