"""Synthetic counter fixtures: never enumerate, sample or control another running app."""
from types import SimpleNamespace
import sys

import pytest

from tools import measure_process as meter


def fake_run(samples, interval=5):
    clock = [0]

    def tick(delay):
        clock[0] += interval

    meter.measure(iter(samples).__next__, 5 * (len(samples) - 1), now=lambda: clock[0], wait=tick)


def test_deltas_peak_and_private_identity(capsys):
    fake_run([meter.Sample("PRIVATE", 100, 25, 8, 400, 900),
              meter.Sample("PRIVATE", 105, 35, 9, 402, 920),
              meter.Sample("PRIVATE", 115, 30, 7, 410, 930)])
    text = capsys.readouterr().out
    assert "10.00  15.0000  30  7  10  30" in text
    assert "mean 150.00, median 150.00, p95 200.00, peak 200.00" in text
    assert "peak 35 bytes. Change +5 bytes" in text
    assert "PRIVATE" not in text


def test_missing_and_reset_io_stay_unknown(capsys):
    fake_run([meter.Sample(1, 0, 5, read_bytes=10, write_bytes=10),
              meter.Sample(1, 0, 5, read_bytes=0),
              meter.Sample(1, 0, 5, read_bytes=40, write_bytes=30)])
    assert "10.00  0.0000  5  unknown  unknown  unknown" in capsys.readouterr().out


@pytest.mark.parametrize("second", [
    meter.Sample(2, 20, 10), meter.Sample(1, 4, 10),
    meter.Sample(1, float("nan"), 10), meter.Sample(1, 20, -1)])
def test_generation_reset_and_bad_samples_refused(second, capsys):
    with pytest.raises(ValueError):
        fake_run([meter.Sample(1, 5, 10), second])
    assert "COMPLETE" not in capsys.readouterr().out


def test_sampling_gap_refused():
    with pytest.raises(ValueError):
        fake_run([meter.Sample(1, 0, 5)] * 2, interval=11)


@pytest.mark.parametrize("args", [["0"], ["-5"], ["1;echo"], ["123", "61"],
                                  ["2147483648"], ["42", "3605"], ["43", "5", "extra"]])
def test_bad_arguments_never_read_counters(args, monkeypatch, capsys):
    monkeypatch.setattr(meter, "_linux", lambda pid: pytest.fail("counter read"))
    monkeypatch.setattr(sys, "platform", "linux")
    assert meter.main(args) == 2
    assert "INCOMPLETE" in capsys.readouterr().err


def test_private_errors_not_echoed(monkeypatch, capsys):
    def fail(pid):
        raise PermissionError("PRIVATE")
    monkeypatch.setattr(meter, "_linux", fail)
    monkeypatch.setattr(sys, "platform", "linux")
    assert meter.main(["34567"]) == 2
    result = capsys.readouterr()
    assert "PRIVATE" not in result.err + result.out


def test_linux_ticks_ignore_children_and_comm():
    fields = [b"S"] + [b"0"] * 21
    fields[11:15] = [b"60", b"20", b"12345", b"12345"]
    fields[19:22] = [b"13", b"90000", b"37"]
    assert meter._linux_stat(b"10 (not ) private\n) " + b" ".join(fields)) == (13, 80, 37)
    fields[0] = b"Z"
    with pytest.raises(ValueError):
        meter._linux_stat(b"10 (gone) " + b" ".join(fields))


def test_mac_counter_selection_and_clock(monkeypatch):
    def run(argv, **kwargs):
        assert argv == ["/bin/ps", "-p", "21", "-o", "uid=,lstart=,time=,rss=,state="]
        assert kwargs["timeout"] == 3 and kwargs["env"]["LC_ALL"] == "C"
        return SimpleNamespace(stdout=b"501 Sun Dec 27 07:30:00 2026 1:02:03.50 1024 S+\n")
    monkeypatch.setattr(meter.subprocess, "run", run)
    monkeypatch.setattr(meter.os, "geteuid", lambda: 501, raising=False)
    assert meter._mac(21) == meter.Sample("Sun Dec 27 07:30:00 2026", 3723.5, 1048576)
    with pytest.raises(ValueError):
        meter._mac_row("502 Sun Dec 27 07:30:00 2026 0:01.01 2 S", 501)


def test_windows_uses_only_limited_handle_and_closes_it(monkeypatch):
    import ctypes

    closed = []

    def open_process(mode, inherit, pid):
        assert (mode, inherit, pid) == (0x1000, False, 21)
        return 300

    def times(handle, created, *ignored):
        created._obj.value = 25
        return True

    def counters(handle):
        assert handle == 300
        return 1.25, 120, 45

    kernel = SimpleNamespace(OpenProcess=open_process, GetProcessTimes=times,
                             CloseHandle=lambda handle: closed.append(handle.value))
    monkeypatch.setattr(ctypes, "WinDLL", lambda *args, **kw: kernel, raising=False)
    module = SimpleNamespace(process_counters=counters)
    monkeypatch.setitem(sys.modules, "megalodon_windows.resources", module)
    assert meter._windows(21) == meter.Sample(25, 1.25, 120, 45)
    def handle_count(handle, out):
        out._obj.value = 14
        return True

    kernel.GetProcessHandleCount = handle_count
    assert meter._windows(21).handles == 14
    module.process_counters = lambda h: (None, None, None)
    with pytest.raises(OSError):
        meter._windows(21)
    assert closed == [300, 300, 300]


def test_file_descriptor_limit_and_inaccessible(monkeypatch, tmp_path):
    from contextlib import nullcontext

    assert meter._descriptor_count(tmp_path/'missing') is None
    assert meter._descriptor_count(tmp_path) == 0
    with monkeypatch.context() as patch:
        patch.setattr(meter.os, 'scandir', lambda _: nullcontext(iter(range(4096))))
        assert meter._descriptor_count(tmp_path) == 4096
        patch.setattr(meter.os, 'scandir', lambda _: nullcontext(iter(range(4097))))
        assert meter._descriptor_count(tmp_path) is None
