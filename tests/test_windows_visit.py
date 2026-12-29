"""Windows visit review uses invented files and never needs native process access."""
import hashlib
import json
import zipfile

import pytest

from tools import resource_session as rs
from tools import windows_visit as visit


def fixture():
    report = dict(schema="megalodon-visit-v1", mode="Synthetic example only", profile="quick",
                  intervals=6, utc="Simulated clock", skippedSlots=0, checks=[],
                  inventory=dict(copies=[dict(startLinks=2, duplicate=False)], backups=0, unresolved=0),
                  components=[dict(component="Desktop", samples=6, comparable=6, meanCPU=1.25, peakMiB=46)])
    raw = '"sample","component","processes","seconds","rss","private","threads","handles","cpu","reads","writes"\r\n'
    raw += "".join(f'"{i}","Desktop","1","5","{(40+i)*1048576}",,"3","10","1.25","50",\r\n'
                   for i in range(1, 7))
    return report, raw


def files(report, raw):
    data = {"index.html": b"<p>private marker</p>", "report.json": json.dumps(report).encode("utf-8-sig"),
            "samples.csv": raw.encode("utf-8-sig")}
    data["SHA256SUMS.txt"] = "".join(f"{hashlib.sha256(value).hexdigest()}  {key}\r\n"
                                    for key, value in data.items()).encode("ascii")
    return data


def bundle(tmp_path, data):
    path = tmp_path/"visit.zip"
    with zipfile.ZipFile(path, "x", compression=zipfile.ZIP_DEFLATED) as z:
        for name, value in data.items():
            z.writestr(name, value)
    return path


def test_menu_and_folder_equivalence(tmp_path, monkeypatch, capsys):
    report, raw = fixture()
    data = files(report, raw)
    for name, value in data.items():
        (tmp_path/name).write_bytes(value)
    archive = bundle(tmp_path, data)
    before = {p: p.read_bytes() for p in tmp_path.iterdir()}
    answers = iter(["15", str(archive)])
    monkeypatch.setattr("builtins.input", lambda _: next(answers))
    monkeypatch.setattr(rs, "record", lambda *_: pytest.fail("native collection"))
    assert rs.center() == 0
    result = visit.review(tmp_path, rs.bounded)
    assert result in capsys.readouterr().out
    assert "SYNTHETIC" in result and "1.2500% (6/6)" in result and "46.00 MiB" in result
    assert "Simulated installation" in result and "Review Start" not in result
    assert "private marker" not in result
    assert {p: p.read_bytes() for p in tmp_path.iterdir()} == before


def test_missing_counters_and_split_installations(tmp_path):
    report, raw = fixture()
    report.update(mode="Local observation", utc="2026-12-28T10:01:02.0000000+00:00")
    report["inventory"]["copies"] = [dict(startLinks=1, duplicate=True) for _ in range(2)]
    report["components"][0].update(comparable=0, meanCPU=None)
    result = visit.review(bundle(tmp_path, files(report, raw.replace('"1.25"', '""'))), rs.bounded)
    assert "Partial coverage" in result and "unknown (0/6)" in result and "different installations" in result
    assert "unverified" in result and "SYNTHETIC" not in result


def test_comma_decimal_and_no_workers(tmp_path):
    report, raw = fixture()
    raw = raw.replace('"1.25"', '"1,25"')
    assert "1.2500%" in visit.review(bundle(tmp_path, files(report, raw)), rs.bounded)
    report["components"] = []
    for name, data in files(report, raw.splitlines()[0]+"\n").items():
        (tmp_path/name).write_bytes(data)
    assert "0/6 intervals" in visit.review(tmp_path, rs.bounded)


@pytest.mark.parametrize("issue", ["mean", "peak", "clock", "mode", "slot", "repeated", "reset",
                                   "skipped", "component", "schema", "seconds", "checksum", "extra", "size"])
def test_inconsistent_or_unexpected_evidence(tmp_path, issue):
    report, raw = fixture()
    if issue == "mean":
        report["components"][0]["meanCPU"] = True
    elif issue == "peak":
        report["components"][0]["peakMiB"] = 45
    elif issue == "clock":
        report["utc"] = "2026-12-28"
    elif issue == "mode":
        report["mode"] = "Local observation"
    elif issue == "slot":
        raw = raw.replace('"6","Desktop"', '"7","Desktop"')
    elif issue == "repeated":
        raw = raw.replace('"6","Desktop"', '"5","Desktop"')
    elif issue == "reset":
        raw = raw.replace('"1.25"', '"-1.25"')
    elif issue == "skipped":
        report["skippedSlots"] = 1
    elif issue == "component":
        raw = raw.replace("Desktop", "private marker")
    elif issue == "schema":
        report["schema"] = rs.SCHEMA
    elif issue == "seconds":
        raw = raw.replace(',"5","4', ',"12","4')
    data = files(report, raw)
    if issue == "checksum":
        data["index.html"] += b"changed"
    elif issue == "extra":
        data["other"] = b"extra"
    elif issue == "size":
        data["report.json"] = b" "*(visit.LIMITS["report.json"]+1)
    with pytest.raises(ValueError, match="inconsistent"):
        visit.review(bundle(tmp_path, data), rs.bounded)


def test_corrupt_zip_is_actionable(tmp_path, monkeypatch, capsys):
    path = tmp_path/"private-marker.zip"
    path.write_bytes(b"invalid")
    answers = iter(["15", str(path)])
    monkeypatch.setattr("builtins.input", lambda _: next(answers))
    assert rs.center() == 2
    result = capsys.readouterr().out
    assert "Cannot verify" in result and "private-marker" not in result


def test_only_fixed_check_labels_and_statuses_are_shown(tmp_path):
    report, raw = fixture()
    report["checks"] = [dict(name="MEGALODON Boot Monitor", status="Blocked", observed="private marker"),
                        dict(name="private marker", status="Pass")]
    result = visit.review(bundle(tmp_path, files(report, raw)), rs.bounded)
    assert "MEGALODON Boot Monitor | Blocked" in result and "private marker" not in result
    report["checks"][0]["status"] = "private marker"
    for name, data in files(report, raw).items():
        (tmp_path/name).write_bytes(data)
    with pytest.raises(ValueError):
        visit.review(tmp_path, rs.bounded)


def test_duplicate_member_and_mismatched_summary_rejected(tmp_path):
    report, raw = fixture()
    data = files(report, raw)
    path = bundle(tmp_path, data)
    with pytest.warns(UserWarning), zipfile.ZipFile(path, "a") as z:
        z.writestr("report.json", data["report.json"])
    with pytest.raises(ValueError):
        visit.review(path, rs.bounded)
    report["components"][0]["comparable"] = 5
    for name, content in files(report, raw).items():
        (tmp_path/name).write_bytes(content)
    with pytest.raises(ValueError):
        visit.review(tmp_path, rs.bounded)


def test_one_start_link_and_missing_resident_reading(tmp_path):
    report, raw = fixture()
    report.update(mode="Local observation", utc="2026-12-28T10:01:02Z")
    report["inventory"]["copies"] = [dict(startLinks=1, duplicate=False, entryPoints="Present")]
    raw = raw.replace('"42991616"', '""')
    result = visit.review(bundle(tmp_path, files(report, raw)), rs.bounded)
    assert "Only one Start shortcut" in result and "Review Start" in result
    assert "46.00 MiB (5/6)" in result and "Partial coverage" in result
    assert "read 300 B (6/6)" in result and "write unknown (0/6)" in result


def test_io_coverage_independent_of_cpu_and_database_growth(tmp_path):
    report, raw = fixture()
    report.update(mode="Local observation", utc="2026-12-28T10:01:02Z")
    report["checks"] = [dict(name="Database before and after", status="Review", observed=[
        dict(databaseBytes=12288, walBytes=None), dict(databaseBytes=8192, walBytes=4096)])]
    raw = raw.replace('"50",', ',"0"', 1)
    report["components"][0].update(comparable=5)
    raw = raw.replace('"1.25"', '""', 1)
    result = visit.review(bundle(tmp_path, files(report, raw)), rs.bounded)
    assert "read 250 B (5/6)" in result and "write 0 B (1/6)" in result
    assert "database -4096 B" in result and "WAL unknown" in result


@pytest.mark.parametrize("issue", ["extra-link", "invalid-duration", "bad-size"])
def test_contradictory_installation_or_io(tmp_path, issue):
    report, raw = fixture()
    if issue == "extra-link":
        report["inventory"]["copies"].append(dict(startLinks=1, duplicate=False))
    if issue == "invalid-duration":
        raw = raw.replace('"5","42991616"', '"12","42991616"').replace('"1.25"', '""')
        report["components"][0].update(comparable=0, meanCPU=None)
    if issue == "bad-size":
        report["checks"] = [dict(name="Database before and after", status="Review", observed=[
            dict(databaseBytes=True), dict(databaseBytes=1)])]
    with pytest.raises(ValueError):
        visit.review(bundle(tmp_path, files(report, raw)), rs.bounded)


def test_io_exact_integers_and_separate_wal(tmp_path):
    report, raw = fixture()
    report.update(mode="Local observation", utc="2026-12-28T10:01:02Z")
    report["checks"] = [dict(name="Database before and after", status="Review", observed=[
        dict(databaseBytes=1024, walBytes=0), dict(databaseBytes=1024, walBytes=1024)])]
    raw = raw.replace('"50"', '"9007199254740993"', 1)
    result = visit.review(bundle(tmp_path, files(report, raw)), rs.bounded)
    assert "read 9007199254741243 B" in result and "database +0 B | WAL +1024 B" in result
    for name, value in files(report, raw.replace('"50"', '"0.3"')).items():
        (tmp_path/name).write_bytes(value)
    with pytest.raises(ValueError):
        visit.review(tmp_path, rs.bounded)


@pytest.mark.parametrize("mode", ["demo", "live", "unknown"])
def test_optional_inspection_requires_reported_demo(tmp_path, mode):
    report, raw = fixture()
    report.update(mode="Local observation", utc="2026-12-28T10:01:02Z")
    report["inventory"]["copies"] = [dict(startLinks=1, duplicate=False, entryPoints="Present")]
    report["checks"] = [
        dict(name="MEGALODON", status="Pass", observed={"demo": "-I -B -m megalodon_windows",
             "live": "-I -B -m megalodon_windows --live", "unknown": "private marker"}[mode]),
        dict(name="MEGALODON - Inspect packets", status="Optional"),
        dict(name="MEGALODON Boot Monitor", status="Blocked", observed="Access denied"),
        dict(name="MEGALODON Firewall Expiry", status="Blocked", observed="Not found in this account view"),
    ]
    result = visit.review(bundle(tmp_path, files(report, raw)), rs.bounded)
    assert ("Review Start" not in result) == (mode == "demo")
    assert ("Demo launcher" in result) == (mode == "demo")
    assert "Access denied" in result and "Not found in this account view" in result
    assert "private marker" not in result


@pytest.mark.parametrize("new_summary", [False, True])
def test_worker_overlap_from_observed_rows_only(tmp_path, new_summary):
    report, raw = fixture()
    raw = raw.replace('"Desktop","1"', '"Suricata","2"', 2).replace('"Desktop"', '"Suricata"')
    raw = raw.replace('"1.25"', '""', 1).replace('"42991616"', '""')
    raw = "\n".join(raw.splitlines()[:-1]) + "\n"
    summary = report["components"][0]
    summary.update(component="Suricata", samples=5, comparable=4, peakMiB=45)
    if new_summary:
        summary.update(peakProcesses=2, multiProcessSamples=2, residentSamples=4)
    result = visit.review(bundle(tmp_path, files(report, raw)), rs.bounded)
    assert "peak processes 2" in result and "multiple in 2/5 observed intervals" in result
    assert "45.00 MiB (4/6)" in result and "Partial coverage" in result
    assert "duplicate coverage" in result


@pytest.mark.parametrize("field,value", [("peakProcesses", True), ("peakProcesses", 2),
                                         ("multiProcessSamples", 1), ("residentSamples", 5)])
def test_summary_conflicts_with_csv(tmp_path, field, value):
    report, raw = fixture()
    report["components"][0][field] = value
    with pytest.raises(ValueError):
        visit.review(bundle(tmp_path, files(report, raw)), rs.bounded)


def test_installation_link_counts_and_incomplete_sizes(tmp_path):
    report, raw = fixture()
    report.update(mode="Local observation", utc="2026-12-28T10:01:02Z")
    report["inventory"].update(backups=2, copies=[
        dict(startLinks=2, backupLinks=1, duplicate=False, bytes=1048576),
        dict(startLinks=0, backupLinks=2, duplicate=False, bytes=524288),
        dict(startLinks=0, backupLinks=0, duplicate=False, bytes=None),
        dict(startLinks=0, duplicate=False, bytes=0)])
    result = visit.review(bundle(tmp_path, files(report, raw)), rs.bounded)
    assert "Start and backup 1" in result and "backup only 1" in result
    assert "no matched link 1" in result and "unknown 1" in result
    assert "1.50 MiB (3/4 copies measured)" in result and "Preserve all copies" in result
    assert "peak processes 1" in result and "multiple in 0/6" in result


@pytest.mark.parametrize("field,value", [("backupLinks", 1), ("bytes", -1), ("bytes", True)])
def test_contradictory_inventory_limits(tmp_path, field, value):
    report, raw = fixture()
    report["inventory"]["copies"][0][field] = value
    with pytest.raises(ValueError):
        visit.review(bundle(tmp_path, files(report, raw)), rs.bounded)
