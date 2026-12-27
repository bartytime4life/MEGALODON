"""Resource reports use invented readings and simulated time in the test suite."""
import csv
import json

import pytest

from tools import resource_session as rs


def run(folder, minutes=5, mode="synthetic", previous=None, *, reset=False, gap=False):
    timer = [0]

    def read():
        t = timer[0]
        return rs.meter.Sample(1 if reset and t else 0, t/2, 5000+t, read_bytes=t)

    def wait(delay):
        timer[0] += 12 if gap else delay

    return rs.record(read, minutes, mode, folder, previous, now=lambda: timer[0], wait=wait)


@pytest.mark.parametrize("minutes", [5, 15, 60, 240, 480, 1440])
def test_duration_and_outputs(tmp_path, minutes):
    folder = run(tmp_path, minutes)
    report = json.loads((folder/"report.json").read_text())
    assert report["samples"] == minutes*12+1 and report["status"] == "complete"
    assert report["summary"]["cpu_mean"] == report["summary"]["cpu_p95"] == 50
    assert report["summary"]["rss_change"] == minutes*60
    assert report["summary"]["write_bytes"] is None
    with (folder/"samples.csv").open() as stream:
        rows = list(csv.DictReader(stream))
    assert len(rows) == report["samples"]
    assert rows[-1]["read_bytes"] == str(minutes*60) and rows[-1]["write_bytes"] == ""
    assert "generation" not in rows[0] and "pid" not in report
    html = (folder/"index.html").read_text()
    assert "Unknown" in html and "<script" not in html and len(html) < 24000
    assert "default-src 'none'" in html and html.count("<svg") == 2


@pytest.mark.parametrize("failure", ["gap", "reset"])
def test_failure_keeps_partial_only(tmp_path, failure):
    with pytest.raises(ValueError):
        run(tmp_path, **{failure: True})
    folder, = tmp_path.iterdir()
    assert [p.name for p in folder.iterdir()] == ["partial.csv"]


def test_strict_comparison_and_no_overwrite(tmp_path):
    old = run(tmp_path)/"report.json"
    before = old.read_bytes()
    result = run(tmp_path, previous=old)
    assert "CPU +0.00" in (result/"index.html").read_text()
    assert old.read_bytes() == before
    result = run(tmp_path, mode="visible", previous=old)
    assert "Comparison skipped" in (result/"index.html").read_text()
    for invalid in (b"[]", b"<script>test", b"x"*16385,
                    before.replace(b"50.0", b"NaN"), before.replace(b"complete", b"partial")):
        old.write_bytes(invalid)
        result = run(tmp_path, previous=old)
        assert "Comparison skipped" in (result/"index.html").read_text()


def test_invalid_selection_does_not_create_files(tmp_path):
    for args in [(25, "idle"), (1441, "idle"), (5, "unknown")]:
        with pytest.raises(ValueError):
            run(tmp_path, *args)
    assert not list(tmp_path.iterdir())


def test_coverage_missing_middle_is_not_a_complete_trend(tmp_path):
    timer = [0]

    def read():
        t = timer[0]
        return rs.meter.Sample(3, t, 4000, private=2000, threads=2,
                               descriptors=None if t == 100 else 4+t)

    def wait(delay):
        timer[0] += delay

    folder = rs.record(read, 5, 'idle', tmp_path, now=lambda: timer[0], wait=wait)
    data = json.loads((folder/'report.json').read_text())
    assert data['counters']['threads']['samples'] == 61
    assert data['counters']['descriptors'] == dict(first=4, last=304, samples=60, peak=304)
    assert data['counters']['handles']['samples'] == 0
    assert data['summary']['cpu_p95'] == 100
    html = (folder/'index.html').read_text()
    assert '60/61' in html and 'change +300' not in html and 'Peak 304' in html
    assert 'Peak 2,000' in html
    assert 'Unknown' in html


def test_summary_keeps_only_last_row_and_numeric_series():
    session = rs.Session()
    for i in range(61):
        session.add(dict(elapsed_s=i*5, cpu_s=i*i, resident_bytes=i+1,
                         threads=None, descriptors=None, handles=None,
                         private_bytes=None, read_bytes=None, write_bytes=None))
    assert session.summary()['cpu_median'] == 1200
    assert session.summary()['cpu_p95'] == 2260
    assert session.summary()['rss_change'] == 60
    assert session.rates.itemsize == session.memory.itemsize == 8
    assert len(session.rates) == 60 and len(session.memory) == 61
