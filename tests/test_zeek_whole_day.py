"""A whole day of home Zeek logs through the ordinary import (issue #445).

The days and their expected answers were committed before the import changed. `zeek_made_up_days.py` builds them.
"""
import gzip
import json
import sys
import time

import pytest

from megalodon.offline import __main__ as offline_cli, analysis, common, compare, zeek
from megalodon.offline_projection import load_offline_projection
import zeek_made_up_days as days

pytestmark = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux descriptor-relative replay")
BOTH = pytest.mark.parametrize("form", ["json", "tsv"])
WRITE = {"json": days.as_json, "tsv": days.as_tsv}


@pytest.fixture
def run(tmp_path, monkeypatch, capsys):
    for module in (zeek, offline_cli, compare):
        monkeypatch.setattr(module, "require_unprivileged_linux", lambda: None)

    def go(files, form="json", *more, out="run", names=None):
        for name, raw in files.items():
            (tmp_path / name).write_bytes(raw)
        code = offline_cli.main(["--source", f"zeek-{form}", "--input-root", str(tmp_path), "--input",
                                 *(names or files), "--output", str(tmp_path / out), "--case", "home",
                                 "--zeek-version", "8.0.12", *more])
        record = tmp_path / out / "manifest.json"
        return code, json.loads(capsys.readouterr().out), json.loads(record.read_text()) if record.exists() else None
    return go


def findings(tmp_path, out="run"):
    return [json.loads(line) for line in (tmp_path / out / "candidates.jsonl").read_text().splitlines()]


def refused(result, code):
    status, summary, record = result
    assert (status, summary["status"], summary["failure_code"]) == (1, "failed", code)
    assert (summary["accepted_records"], record["accepted_records"], record["reports"]) == (0, 0, [])
    return summary


# The five days.

@BOTH
def test_a_quiet_day_loads_and_finds_nothing(run, tmp_path, form):
    code, summary, record = run({"conn.log": WRITE[form](days.spread(2000))}, form)
    assert (code, summary["accepted_records"], summary["candidate_count"]) == (0, 1960, 0)
    assert (record["scanned_records"], record["skipped_unsupported_records"]) == (2000, 40)
    assert load_offline_projection(tmp_path / "run")["summary"]["record_count"] == 1960


def test_a_busy_day_of_100000_flows_loads_in_every_report(run, tmp_path):
    code, summary, record = run({"conn.log": days.as_json(days.spread(100_000))})
    assert (code, summary["accepted_records"], summary["candidate_count"]) == (0, 98_000, 0)
    assert (record["scanned_records"], record["skipped_unsupported_records"]) == (100_000, 2000)
    assert (tmp_path / "run/records.jsonl").read_bytes().count(b"\n") == 98_000
    assert (tmp_path / "run/records.csv").read_bytes().count(b"\n") == 98_001
    shown = load_offline_projection(tmp_path / "run")
    assert (shown["summary"]["record_count"], shown["summary"]["relative_window_minutes"]) == (98_000, 1440)


def test_five_hours_of_steady_lookups_are_one_finding(run, tmp_path):
    code, summary, record = run({"conn.log": days.as_json(days.lookups(300, 22))})
    assert (code, summary["accepted_records"], summary["candidate_count"]) == (0, 6600, 1)
    only, = findings(tmp_path)
    assert only["rule"] == "PORT_53_BURST"
    assert only["evidence"] == {"src": "host-00001", "relative_minute": 0, "last_relative_minute": 299,
                                "busy_minutes": 300, "records": 6600}
    assert "candidates_left_out" not in record
    assert load_offline_projection(tmp_path / "run")["candidates"] == [
        {"rule": "PORT_53_BURST", "status": "candidate", "count": 1}]


@BOTH
def test_a_day_in_24_compressed_files_equals_the_same_day_in_one(run, tmp_path, form):
    rows = list(days.spread(4800))
    files = days.hourly(rows, form)
    assert len(files) == 24
    shuffled = sorted(files, key=lambda name: name[::-1])
    assert shuffled != sorted(files)
    code, summary, record = run(files, form, names=shuffled)
    assert (code, summary["accepted_records"]) == (0, 4704)
    assert record["input_files"] == {"count": 24, "compressed": 24, "gaps": [],
                                     "unpacked_bytes": sum(len(gzip.decompress(raw)) for raw in files.values())}
    assert record["input_bytes"] == sum(map(len, files.values()))
    assert run({"conn.log": WRITE[form](rows)}, form, out="one")[0] == 0
    for name in ("records.jsonl", "records.csv", "baseline.json", "candidates.jsonl"):
        assert (tmp_path / "run" / name).read_bytes() == (tmp_path / "one" / name).read_bytes()
    assert load_offline_projection(tmp_path / "run")["summary"]["record_count"] == 4704


@BOTH
def test_a_missing_hour_is_named_as_unknown(run, tmp_path, form):
    files = days.hourly(days.spread(4800), form, missing={13})
    code, summary, record = run(files, form)
    assert (code, len(files)) == (0, 23)
    gap, = record["input_files"]["gaps"]
    assert summary["input_files"] == record["input_files"]
    # Flows are 18 seconds apart, so the gap is the missing hour and at most one flow's distance on each side.
    assert 13 * 3600 - 20 <= gap["after_offset_us"] / 1e6 <= 13 * 3600
    assert 14 * 3600 <= gap["before_offset_us"] / 1e6 <= 14 * 3600 + 20
    said, = [text for text in load_offline_projection(tmp_path / "run")["limitations"] if "between the files" in text]
    assert "unknown, not quiet" in said and "60 minutes" in said


def test_a_file_that_spans_the_others_covers_their_gap(run):
    flows = list(days.spread(4800))
    early, late, everywhere = flows[:800], flows[4000:-1], [flows[900], flows[-1]]
    def gaps(**files):
        return run({name + ".log": days.as_json(rows) for name, rows in files.items()}, out="-".join(files))[2]["input_files"]["gaps"]
    assert len(gaps(early=early, late=late)) == 1
    # The third file starts inside that gap and ends last, so only the stretch before it stays unknown.
    gap, = gaps(early=early, late=late, everywhere=everywhere)
    assert gap["before_offset_us"] < 5 * 3600 * 1_000_000


@BOTH
def test_a_gap_before_the_first_flow_that_is_kept_keeps_its_length(run, tmp_path, form):
    other = [f for f in days.spread(200, 0, 600) if f["proto"] == "unknown_transport"]
    files = {"a.log": WRITE[form](other), "b.log": WRITE[form](list(days.spread(40, 2 * 3600, 2 * 3600 + 600)))}
    gap, = run(files, form)[2]["input_files"]["gaps"]
    assert 110 * 60 <= (gap["before_offset_us"] - gap["after_offset_us"]) / 1e6 <= 2 * 3600
    said, = [text for text in load_offline_projection(tmp_path / "run")["limitations"] if "between the files" in text]
    assert int(said.split("lasted ")[1].split()[0]) >= 110


# What must still be refused, whole.

@BOTH
def test_one_flow_over_the_limit_refuses_the_log_and_says_how_to_split_it(run, form):
    raw = WRITE[form](days.spread(501))
    assert run({"conn.log": raw}, form, "--max-records", "501", out="fits")[0] == 0
    summary = refused(run({"conn.log": raw}, form, "--max-records", "500"), "RECORD_LIMIT")
    assert summary["record_limit"] == 500
    assert "500 flows" in summary["help"] and "Nothing was imported" in summary["help"] and "hour" in summary["help"]


def test_the_limit_is_100000_flows_for_zeek_and_still_10000_for_packets():
    assert common.ZeekLimits().records == 100_000 and common.Limits().records == 10_000
    for limits, over in ((common.ZeekLimits, 100_001), (common.Limits, 10_001)):
        with pytest.raises(common.OfflineError, match=r"^INVALID_LIMIT$"):
            limits(records=over)


def test_the_limit_counts_all_files_together(run):
    files = days.hourly(days.spread(480))
    assert run(files, "json", "--max-records", "480", out="fits")[0] == 0
    refused(run(files, "json", "--max-records", "479"), "RECORD_LIMIT")


def test_a_small_file_cannot_unpack_into_a_huge_one(run, monkeypatch):
    bomb = gzip.compress(b" " * 300_000_000)
    assert len(bomb) < 400_000
    before = time.monotonic()
    refused(run({"conn.log.gz": bomb}), "INPUT_SIZE_LIMIT")
    lines = gzip.compress((days.as_json(days.spread(50)) + b"\n" * 300_000_000))
    refused(run({"more.log.gz": lines}, out="two"), "INVALID_JSON")
    assert time.monotonic() - before < 20


def test_the_unpacked_size_of_all_files_together_is_limited(run, monkeypatch):
    files = days.hourly(days.spread(480))
    total = sum(len(gzip.decompress(raw)) for raw in files.values())
    monkeypatch.setattr(common.ZeekLimits, "CEILINGS", (total, *common.ZeekLimits.CEILINGS[1:]))
    monkeypatch.setattr(offline_cli, "ZeekLimits", lambda **k: common.ZeekLimits(input_bytes=total, **k))
    assert run(files, out="fits")[0] == 0
    monkeypatch.setattr(offline_cli, "ZeekLimits", lambda **k: common.ZeekLimits(input_bytes=total - 1, **k))
    refused(run(files), "INPUT_SIZE_LIMIT")


@pytest.mark.parametrize("damage, code", [
    (lambda raw: raw[:-9], "INCOMPLETE_GZIP"), (lambda raw: raw[:200], "INCOMPLETE_GZIP"),
    (lambda raw: raw + b"x", "INVALID_GZIP"), (lambda raw: raw + raw, "INVALID_GZIP"),
    (lambda raw: raw[:-8] + bytes(8), "INVALID_GZIP"), (lambda raw: raw[:10] + b"\xff" * 50, "INVALID_GZIP"),
])
def test_a_damaged_compressed_file_refuses_the_run(run, damage, code):
    refused(run({"conn.log.gz": damage(gzip.compress(days.as_json(days.spread(200))))}), code)


@BOTH
def test_two_flows_alike_but_named_differently_by_zeek_are_not_one_given_twice(run, form):
    flow = next(iter(days.spread(200)))
    write = {"json": days.as_json, "tsv": days.as_tsv}[form]
    code, _, record = run({"a.log": write([flow]), "b.log": write([{**flow, "uid": "Cother"}])}, form)
    assert (code, record["accepted_records"]) == (0, 2)


def test_the_same_flows_twice_refuse_the_run(run):
    rows = list(days.spread(200))
    raw = days.as_json(rows)
    refused(run({"a.log": raw}, names=["a.log", "a.log"]), "DUPLICATE_INPUT_FLOWS")
    refused(run({"a.log": raw, "a.log.gz": gzip.compress(raw)}, out="two"), "DUPLICATE_INPUT_FLOWS")
    half = {"a.log": days.as_json(rows[:150]), "b.log": days.as_json(rows[149:])}   # flow 149 is IGMP, left out
    refused(run(half, out="three"), "DUPLICATE_INPUT_FLOWS")


def test_one_bad_file_refuses_the_whole_day(run):
    files = days.hourly(days.spread(480))
    files["conn.05.log.gz"] = gzip.compress(gzip.decompress(files["conn.05.log.gz"]).replace(b'"tcp"', b'"odd"', 1))
    refused(run(files), "UNSUPPORTED_ZEEK_PROTOCOL")


def test_too_many_files_and_a_second_packet_file_are_refused(run, tmp_path):
    names = [f"{n}.log" for n in range(101)]
    refused(run({name: b"{}\n" for name in names}), "INPUT_FILE_LIMIT")
    code = offline_cli.main(["--source", "tshark", "--input-root", str(tmp_path), "--input", "a.pcap", "b.pcap",
                             "--output", str(tmp_path / "packets"), "--case", "home"])
    assert code == 1
    assert json.loads((tmp_path / "packets/manifest.json").read_text())["failure_code"] == "INPUT_FILE_LIMIT"


# Joining and choosing findings.

def burst_evidence(tmp_path, out="run"):
    return [f["evidence"] for f in findings(tmp_path, out) if f["rule"] == "PORT_53_BURST"]


def test_busy_minutes_join_over_a_short_pause_and_not_over_a_long_one(run, tmp_path):
    def day(pause):
        return [*days.lookups(3, 25), *days.lookups(2, 25, first=(3 + pause) * 60)]
    assert run({"conn.log": days.as_json(day(9))})[0] == 0
    assert burst_evidence(tmp_path) == [{"src": "host-00001", "relative_minute": 0, "last_relative_minute": 13,
                                         "busy_minutes": 5, "records": 125}]
    assert run({"conn.log": days.as_json(day(10))}, out="far")[0] == 0
    assert [(e["relative_minute"], e["last_relative_minute"], e["records"]) for e in burst_evidence(tmp_path, "far")
            ] == [(0, 2, 75), (13, 14, 50)]


def test_one_busy_minute_keeps_the_old_wording(run, tmp_path):
    assert run({"conn.log": days.as_json(days.lookups(1, 25))})[0] == 0
    assert burst_evidence(tmp_path) == [{"src": "host-00001", "relative_minute": 0, "records": 25}]


def test_two_computers_are_never_joined(run, tmp_path):
    rows = [*days.lookups(5, 25), *days.lookups(5, 25, source="192.0.2.11")]
    assert run({"conn.log": days.as_json(rows)})[0] == 0
    assert [(e["src"], e["records"]) for e in burst_evidence(tmp_path)] == [("host-00001", 125), ("host-00002", 125)]
    assert load_offline_projection(tmp_path / "run")["candidates"][0]["count"] == 2


def crowded():
    """300 computers that each look up names in one busy minute, and one that contacts a server every 10 seconds."""
    for n in range(300):
        yield from days.lookups(1, 20 + n % 5, source=f"10.1.{n // 200}.{1 + n % 200}", first=n * 60)
    for n in range(40):
        yield days.flow(days.TCP, n * 10, 900_000 + n, "192.0.2.10", "198.51.100.9", 443)


def test_more_than_256_findings_keep_the_strongest_of_each_rule_and_count_the_rest(run, tmp_path):
    code, summary, record = run({"conn.log": days.as_json(crowded())})
    assert (code, summary["candidate_count"], record["candidate_count"]) == (0, 256, 256)
    assert summary["candidates_left_out"] == record["candidates_left_out"] == {"PORT_53_BURST": 45}
    kept = findings(tmp_path)
    assert [f["rule"] for f in kept].count("REGULAR_INTERVAL") == 1
    counts = sorted(f["evidence"]["records"] for f in kept if f["rule"] == "PORT_53_BURST")
    assert counts == sorted(20 + n % 5 for n in range(300))[45:]
    said = load_offline_projection(tmp_path / "run")["limitations"]
    assert any(text.startswith("45 more review candidates were found and left out") for text in said)


def test_the_other_users_of_the_patterns_keep_their_limits():
    import inspect
    source = inspect.getsource(analysis.candidates)
    assert "CANDIDATE_LIMIT" in source
    assert analysis.MAX_FANOUT_RECORDS == 20_000


# Comparing with an earlier day, and older saved runs.

def test_two_whole_days_compare_by_the_hour(run, tmp_path, capsys):
    assert run({"a.log": days.as_json(days.spread(20_000))}, out="a")[0] == 0
    assert run({"b.log": days.as_json(days.spread(30_000, end=days.DAY // 2))}, out="b")[0] == 0
    for name in "ab":
        (tmp_path / f"{name}.json").write_bytes((tmp_path / name / "baseline.json").read_bytes())
    assert compare.main(["--input-root", str(tmp_path), "--reference", "a.json", "--current", "b.json"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["relative_minute_bin"] == 60
    assert [row["minute"] for row in result["changed_relative_minutes"]] == [60 * n for n in range(24)]
    assert [row["change"] for row in result["changed_relative_minutes"]] == ["share_increased"] * 12 + ["not_in_current"] * 12


def test_a_whole_day_can_be_the_reference_for_the_next(run, tmp_path):
    assert run({"a.log": days.as_json(days.spread(20_000))}, out="a")[0] == 0
    (tmp_path / "ref.json").write_bytes((tmp_path / "a/baseline.json").read_bytes())
    rows = [*days.spread(20_000), days.flow(days.TCP, 5, 999_999, "192.0.2.10", "198.51.100.9", 8443)]
    code, _, record = run({"b.log": days.as_json(rows)}, "json", "--reference-baseline", "ref.json", out="b")
    assert code == 0 and record["reference_baseline_used"] is True
    assert [(f["rule"], f["evidence"]["port"]) for f in findings(tmp_path, "b")] == [("NEW_DESTINATION_PORT", 8443)]


def test_a_day_with_very_many_ports_opens_and_compares(run, tmp_path, capsys):
    rows = [{**f, "id.resp_p": 1 + n % 65535} if f["proto"] == "udp" else f
            for n, f in enumerate(days.spread(70_000))]
    assert run({"a.log": days.as_json(rows)}, out="a")[0] == 0
    raw = (tmp_path / "a/baseline.json").read_bytes()
    assert len(raw) > 1024 * 1024
    assert load_offline_projection(tmp_path / "a")["summary"]["destination_ports_truncated"] is True
    (tmp_path / "a.json").write_bytes(raw)
    assert run({"b.log": days.as_json(days.spread(20_000))}, out="b")[0] == 0
    (tmp_path / "b.json").write_bytes((tmp_path / "b/baseline.json").read_bytes())
    assert compare.main(["--input-root", str(tmp_path), "--reference", "a.json", "--current", "b.json"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["truncated"] is True and len(result["changed_destination_ports"]) == 256
    assert result["changed_destination_ports_count"] > 20_000


def test_a_run_saved_with_the_old_limits_still_opens(run, tmp_path):
    from dataclasses import asdict
    assert run({"conn.log": days.as_json(days.spread(500))})[0] == 0
    path = tmp_path / "run/manifest.json"
    record = json.loads(path.read_text())
    record["limits"] = asdict(common.Limits())
    path.write_text(json.dumps(record))
    assert load_offline_projection(tmp_path / "run")["run"]["accepted_records"] == 490


@pytest.mark.parametrize("change", [
    {"candidates_left_out": {"PORT_53_BURST": 3}}, {"candidates_left_out": {}}, {"candidates_left_out": {"ODD": 1}},
    {"input_files": {"count": 1, "compressed": 0, "gaps": [], "unpacked_bytes": 5}},
    {"input_files": {"count": 2, "compressed": 3, "gaps": [], "unpacked_bytes": 5}},
    {"input_files": {"count": 2, "compressed": 1, "gaps": [{"after_offset_us": 9, "before_offset_us": 1}], "unpacked_bytes": 5}},
    {"input_files": {"count": 2, "compressed": 1, "unpacked_bytes": 5}},
])
def test_the_hud_refuses_a_run_record_that_contradicts_itself(run, tmp_path, change):
    assert run({"conn.log": days.as_json(days.spread(500))})[0] == 0
    path = tmp_path / "run/manifest.json"
    path.write_text(json.dumps({**json.loads(path.read_text()), **change}))
    with pytest.raises(common.OfflineError, match=r"^INVALID_OFFLINE_MANIFEST$"):
        load_offline_projection(tmp_path / "run")


@pytest.mark.parametrize("change", [
    {"busy_minutes": 301}, {"busy_minutes": 1}, {"records": 6601}, {"records": 5999}, {"last_relative_minute": 0},
    {"last_relative_minute": 68_374_081}, {"extra": 1},
])
def test_the_hud_refuses_a_joined_finding_the_day_cannot_hold(run, tmp_path, change):
    assert run({"conn.log": days.as_json(days.lookups(300, 22))})[0] == 0
    path = tmp_path / "run/candidates.jsonl"
    finding = json.loads(path.read_text())
    finding["evidence"].update(change)
    path.write_text(json.dumps(finding) + "\n")
    with pytest.raises(common.OfflineError, match=r"^INVALID_OFFLINE_CANDIDATE$"):
        load_offline_projection(tmp_path / "run")
