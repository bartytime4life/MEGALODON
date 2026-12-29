"""Resource reports use invented readings and simulated time in the test suite."""
import csv
import json
from pathlib import Path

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
    assert rs.verified(folder/"report.json") == report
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


@pytest.mark.parametrize("changed", [*rs.COMPLETE, rs.MANIFEST])
def test_modified_or_missing_reference_prevents_comparison(tmp_path, changed):
    folder = run(tmp_path)
    old = folder/"report.json"
    assert rs.verified(old)["samples"] == 61
    path = folder/changed
    original = path.read_bytes()
    path.write_bytes(original+b" ")
    with pytest.raises(ValueError):
        rs.verified(old)
    other = run(tmp_path, previous=old)
    assert "Comparison skipped" in (other/"index.html").read_text()
    assert rs.verified(other/"report.json")["samples"] == 61
    path.unlink()
    with pytest.raises(ValueError):
        rs.verified(old)


def test_recalculated_summary_and_storage_coverage(tmp_path):
    folder = run(tmp_path)
    old = folder/"report.json"
    other = run(tmp_path, previous=old)
    html = (other/"index.html").read_text()
    assert "<th>Earlier</th><th>Current</th>" in html
    assert "<th>Written (MiB)</th><td>Unknown</td><td>Unknown</td><td>Unknown</td>" in html
    summary = json.loads(old.read_text())
    summary["summary"]["cpu_mean"] = 0
    old.write_text(json.dumps(summary))
    (folder/rs.MANIFEST).unlink()
    rs.manifest(folder, rs.COMPLETE)
    with pytest.raises(ValueError):
        rs.verified(old)


def test_interruption_recovery_is_separate_partial_and_read_only(tmp_path, monkeypatch, capsys):
    clock = [0]

    def wait(delay):
        if clock[0] >= 15:
            raise KeyboardInterrupt
        clock[0] += delay

    with pytest.raises(KeyboardInterrupt):
        rs.record(lambda: rs.meter.Sample(2, clock[0], 64), 5, "visible", tmp_path,
                  now=lambda: clock[0], wait=wait)
    source, = tmp_path.iterdir()
    path = source/"partial.csv"
    original = path.read_bytes()
    monkeypatch.setattr(rs.sys, "argv", ["resource_session.py", "--recover", str(path), "--out", str(tmp_path)])
    assert rs.main() == 0
    assert "Partial only" in capsys.readouterr().out
    folder, = tmp_path.glob("MEGALODON-partial-*")
    report = json.loads((folder/"partial.json").read_text())
    assert report["samples"] == 4 and report["status"] == "partial"
    assert report["elapsed_s"] == 15 and report["summary"]["cpu_mean"] == 100
    assert report["source_csv_sha256"] == rs.digest(path)
    assert "Partial session" in (folder/"index.html").read_text()
    assert not (folder/"report.json").exists()
    assert path.read_bytes() == original and list(source.iterdir()) == [path]
    with pytest.raises(ValueError):
        rs.verified(folder/"partial.json")


@pytest.mark.parametrize("bad", [
    b"5,1,64,,,,,,", b"0,0,10,,,,,,\n", b"5,-1,64,,,,,,\n", b"5,NaN,64,,,,,,\n",
    b"5,1,64,=1,,,,,\n", b"12,1,64,,,,,,\n", b"5,1,64,,,,,,extra,\n", b"x"*321+b"\n",
    b"5,1,64,,5,,,,\n", b"5,2,64,,,,,,\n10,1,64,,,,,,\n", b"5,3,64,,,,,,\n10,4,64,,0,,,,\n"
])
def test_bad_partial_data_never_creates_a_report(tmp_path, bad):
    path = tmp_path/"partial.csv"
    path.write_bytes((",".join(rs.FIELDS)+"\n0,0,64,,,,,,\n").encode()+bad)
    with pytest.raises(ValueError):
        rs.recover(path, tmp_path)
    assert list(tmp_path.iterdir()) == [path]


def test_symlink_input_refused(tmp_path):
    original = run(tmp_path)/"samples.csv"
    other = tmp_path/"partial.csv"
    try:
        other.symlink_to(original)
    except OSError:
        pytest.skip("Symlinks unavailable")
    with pytest.raises(ValueError):
        rs.recover(other, tmp_path)


def test_delayed_samples_that_catch_up_can_be_verified(tmp_path):
    clock = [0]
    ticks = iter([8, 16, 16.1, *range(20, 301, 5)])

    def wait(delay):
        clock[0] = next(ticks)

    folder = rs.record(lambda: rs.meter.Sample(1, clock[0], 64), 5, "synthetic", tmp_path,
                       now=lambda: clock[0], wait=wait)
    assert rs.verified(folder/"report.json")["samples"] == 61


def test_report_destination_rejects_checkout(tmp_path, monkeypatch):
    checkout = tmp_path / "checkout"
    checkout.mkdir()
    monkeypatch.setattr(rs, "__file__", str(checkout / "tools" / "resource_session.py"))
    with pytest.raises(ValueError):
        run(checkout)
    assert not list(checkout.iterdir())


def test_capture_and_verify_agree_on_an_over_long_interval(tmp_path):
    # A scheduling stall that pushes one sample interval past the 0 < interval <= 10 s bound must be refused the
    # same way on both paths, so a report never saves and then fails its own verification. The capture path refuses
    # it while recording (meter.observations enforces the bound, so record() writes no report.json)...
    capture = tmp_path / "capture"
    capture.mkdir()
    with pytest.raises(ValueError):
        run(capture, gap=True)                         # every interval is 12 s
    folder, = capture.iterdir()
    assert [p.name for p in folder.iterdir()] == ["partial.csv"], "the refused capture certified no report"

    # ...and the verify path refuses a samples.csv holding the same over-long interval. Start from a good capture
    # (all intervals within the bound) and push the tail ahead by 12 s, so exactly one interval exceeds 10 s.
    verify = tmp_path / "verify"
    verify.mkdir()
    good = run(verify)
    path = good / "samples.csv"
    rows = path.read_text().splitlines()
    for i in range(3, len(rows)):
        first, rest = rows[i].split(",", 1)
        rows[i] = f"{float(first) + 12:g},{rest}"
    path.write_text("\n".join(rows) + "\n")
    with pytest.raises(ValueError):
        rs.replay(path)
    (good / rs.MANIFEST).unlink()
    rs.manifest(good, rs.COMPLETE)
    with pytest.raises(ValueError):
        rs.verified(good / "report.json")


def test_final_duration_still_bound_on_replay(tmp_path):
    folder = run(tmp_path)
    path = folder / "samples.csv"
    rows = path.read_text().splitlines()
    for i in range(1, len(rows)):
        rows[i] = str((i - 1) * 4) + "," + rows[i].split(",", 1)[1]
    path.write_text("\n".join(rows) + "\n")
    session, _ = rs.replay(path)
    report = json.loads((folder / "report.json").read_text())
    report["summary"] = session.summary()
    (folder / "report.json").write_text(json.dumps(report))
    (folder / rs.MANIFEST).unlink()
    rs.manifest(folder, rs.COMPLETE)
    with pytest.raises(ValueError):
        rs.verified(folder / "report.json")


def choose(monkeypatch, *answers):
    it = iter(answers)
    monkeypatch.setattr("builtins.input", lambda _: str(next(it)))
    return rs.center()


def test_default_checks_reporting_without_sampling(tmp_path, monkeypatch):
    for reader in ("_linux", "_windows", "_mac"):
        monkeypatch.setattr(rs.meter, reader, lambda *_: pytest.fail("live sampling"))
    assert choose(monkeypatch, "", tmp_path) == 0
    first, = tmp_path.iterdir()
    second = rs.demo(tmp_path)
    assert (first/rs.MANIFEST).read_bytes() == (second/rs.MANIFEST).read_bytes()
    data = rs.verified(first/"report.json")
    assert data["workload"] == "demo" and data["started_utc"] is None
    assert data["resident"]["last_bytes"] == 58*rs.MIB
    assert "no device sampled" in (first/"index.html").read_text()
    assert choose(monkeypatch, "11", first) == 0
    assert choose(monkeypatch, "4", "") == 2
    assert choose(monkeypatch, "7", "A", "no") == 2


@pytest.mark.parametrize("key", list(rs.PAIRS))
def test_directional_comparisons(tmp_path, key, monkeypatch):
    a, b = rs.PAIRS[key]
    left, right = run(tmp_path, mode=a), run(tmp_path, mode=b)
    assert choose(monkeypatch, key, "", left, right, tmp_path) == 0
    folder, = tmp_path.glob("MEGALODON-comparison-*")
    data = json.loads((folder/"comparison.json").read_text())
    assert [r["workload"] for r in data["sessions"]] == [a, b]
    assert "Unknown" in (folder/"index.html").read_text()
    for first, second, kind in [(right, left, key), (left, right, "10"),
                                (left, run(tmp_path, 15, b), key), (rs.demo(tmp_path), right, key)]:
        with pytest.raises(ValueError):
            rs.compare_saved(first, second, tmp_path, kind)
    (right/"samples.csv").write_bytes(b"bad")
    with pytest.raises(ValueError):
        rs.compare_saved(left, right, tmp_path, key)


def test_history_rebuilds_from_checked_values(tmp_path):
    a, b = run(tmp_path, 30, "active"), run(tmp_path, 30, "active")
    original = json.loads((b/"report.json").read_text())
    original["started_utc"] = "<script>untrusted</script>"
    (b/"report.json").write_text(json.dumps(original))
    hashes = "".join(f"{rs.digest(b/name)}  {name}\n" for name in rs.COMPLETE)
    (b/rs.MANIFEST).write_bytes(hashes.encode())
    folder = rs.compare_saved(a, b, tmp_path, "10")
    assert "untrusted" not in (folder/"index.html").read_text()
    assert "untrusted" not in (folder/"comparison.json").read_text()
    original["resident"]["mean_bytes"] = 0
    (b/"report.json").write_text(json.dumps(original))
    hashes = "".join(f"{rs.digest(b/name)}  {name}\n" for name in rs.COMPLETE)
    (b/rs.MANIFEST).write_bytes(hashes.encode())
    with pytest.raises(ValueError):
        rs.compare_saved(a, b, tmp_path, "10")


@pytest.mark.parametrize("choice, side, mode, minutes", [
    ("2", "", "idle", 5), ("3", "", "normal", 15), ("4", "", "active", 30),
    ("5", "", "endurance", 60), ("6", "", "overnight", 480),
    ("7", "A", "ai-off", 5), ("8", "B", "minimized", 5), ("9", "B", "boot", 5),
])
def test_explicit_profile_selection(tmp_path, monkeypatch, choice, side, mode, minutes):
    calls = []

    def capture(read, duration, label, parent):
        calls.append((duration, label, parent))
        return parent

    monkeypatch.setattr(rs, "record", capture)
    answers = [choice, side] if side else [choice]
    assert choose(monkeypatch, *answers, "MEASURE", "1234", tmp_path) == 0
    assert calls == [(minutes, mode, tmp_path)]


def test_comparison_discards_earlier_charts(tmp_path, monkeypatch):
    import gc
    import weakref

    refs = []
    first, second = run(tmp_path, mode="desktop"), run(tmp_path, mode="boot")
    inspect = rs.inspect_session

    def check(path):
        gc.collect()
        assert not any(ref() is not None for ref in refs)
        report, series, digest = inspect(path)
        refs.append(weakref.ref(series))
        return report, series, digest

    monkeypatch.setattr(rs, "inspect_session", check)
    output = rs.compare_saved(first, second, tmp_path, "9")
    data = json.loads((output/"comparison.json").read_text())
    assert len(refs) == 2
    assert [row["resident"]["mean_bytes"] for row in data["sessions"]] == [5150, 5150]


def test_snapshot_authority_and_unknowns(tmp_path, monkeypatch):
    from tools import workstation_hardware as hw

    calls = []

    def inventory(folder):
        calls.append(folder)
        return [dict(check="GPU", state="SKIP", detail="Missing <counter>"),
                dict(check="CPU", state="PASS", detail="Logical", metrics=dict(logical_cpus=8))]

    monkeypatch.setattr(hw, "run", inventory)
    assert choose(monkeypatch, "14", "") == 2
    assert not calls and not list(tmp_path.iterdir())
    assert choose(monkeypatch, "14", "MEASURE", tmp_path) == 0
    assert calls == [tmp_path.resolve()]
    output, = tmp_path.iterdir()
    data = json.loads((output/"check.json").read_text())
    assert data["kind"] == "hardware" and "metrics" not in data["checks"][0]
    assert "Missing &lt;counter&gt;" in (output/"index.html").read_text()
    assert rs.digest(output/"check.json") in (output/rs.MANIFEST).read_text()


@pytest.mark.parametrize("state, result", [("BLOCKED", 2), ("PASS", 0), ("FAIL", 2)])
def test_sqlite_stays_separate_from_process_sessions(tmp_path, monkeypatch, state, result):
    from tools import workstation_soak as soak

    monkeypatch.setattr(soak, "sqlite_control", lambda _: [dict(check="SQLite", state=state, detail="Test")])
    assert choose(monkeypatch, "13", tmp_path) == result
    output, = tmp_path.iterdir()
    assert not (output/"report.json").exists()
    assert json.loads((output/"check.json").read_text())["kind"] == "sqlite-control"

@pytest.mark.parametrize("failure", ["report.json", "SHA256SUMS.txt", "rename"])
def test_finalization_error_keeps_recoverable_csv(tmp_path, monkeypatch, failure):
    original = Path.open
    rename = Path.rename

    def opened(path, *args, **kwargs):
        if path.name == failure:
            raise OSError("fixture write failed")
        return original(path, *args, **kwargs)

    def renamed(path, *args, **kwargs):
        if failure == "rename":
            raise OSError("fixture rename failed")
        return rename(path, *args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(Path, "open", opened)
        patch.setattr(Path, "rename", renamed)
        with pytest.raises(OSError, match="fixture"):
            run(tmp_path)
    folder, = tmp_path.iterdir()
    partial = folder/"partial.csv"
    before = partial.read_bytes()
    assert not (folder/"samples.csv").exists()
    with pytest.raises((OSError, ValueError)):
        rs.verified(folder/"report.json")
    recovered = rs.recover(partial, tmp_path)
    report = json.loads((recovered/"partial.json").read_text())
    assert report["status"] == "partial" and report["samples"] == 61
    assert partial.read_bytes() == before
    assert rs.verified(run(tmp_path)/"report.json")["samples"] == 61
