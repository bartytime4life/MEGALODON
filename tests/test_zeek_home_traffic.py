"""The ordinary Zeek import on logs Zeek 8.0.12 wrote for made-up home traffic (issue #445).

Flows of other protocols are left out and counted; anything malformed still refuses the whole file. The pinned
profile reader keeps refusing, which tests/test_zeek_profile_admission.py and test_zeek_profile_8012.py check.
"""
from decimal import Decimal
import hashlib
import json
from pathlib import Path
import sys

import pytest

from megalodon.offline import __main__ as offline_cli, common, zeek
from megalodon.offline.common import Limits, OfflineError, seconds_us
from megalodon.offline_projection import load_offline_projection
from tools import zeek_made_up_traffic as traffic

pytestmark = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux descriptor-relative replay")
FIXTURES = Path(__file__).parent / "fixtures" / "zeek_home_traffic"
RAW = {"json": (FIXTURES / "home.jsonl").read_bytes(), "tsv": (FIXTURES / "home.tsv").read_bytes()}
DIGESTS = {"json": "18ec8da10f8d4ffc7d3c5a6f1f753c024ea43e6a58e7547e52621cfdd1bbee3e",
           "tsv": "6a3c91bfa1412844228fb9beed0551ebe09e1563fe6238293406aebcce4d30c3"}
BOTH = pytest.mark.parametrize("form", ["json", "tsv"])


@pytest.fixture
def read(tmp_path, monkeypatch):
    monkeypatch.setattr(zeek, "require_unprivileged_linux", lambda: None)
    monkeypatch.setattr(offline_cli, "require_unprivileged_linux", lambda: None)

    def run(raw, form, limits=Limits()):
        (tmp_path / "conn.log").write_bytes(raw)
        return zeek.replay(str(tmp_path), "conn.log", format=form, producer_version="8.0.12", limits=limits)
    return run


@pytest.fixture
def command(tmp_path, read, capsys):
    def run(raw, form):
        (tmp_path / "conn.log").write_bytes(raw)
        code = offline_cli.main(["--source", f"zeek-{form}", "--input-root", str(tmp_path), "--input", "conn.log",
                                 "--output", str(tmp_path / "run"), "--case", "home", "--zeek-version", "8.0.12"])
        return code, json.loads(capsys.readouterr().out), json.loads((tmp_path / "run" / "manifest.json").read_text())
    return run


def only_other(form):
    lines = RAW[form].splitlines(keepends=True)
    return b"".join(line for line in lines if line.startswith(b"#") or b"unknown_transport" in line)


def test_the_traffic_script_still_builds_the_file_zeek_read(tmp_path, capsys):
    assert traffic.main([str(tmp_path / "new")]) == 0
    assert hashlib.sha256((tmp_path / "new" / "home.pcap").read_bytes()).hexdigest() == (
        "5bea900d5962092ac3ae0a54370a08e9402d38b33ff39d67e97d96d0ed1171dd")


@BOTH
def test_igmp_sctp_and_esp_are_left_out_and_counted(read, form):
    assert hashlib.sha256(RAW[form]).hexdigest() == DIGESTS[form]
    assert RAW[form].count(b"unknown_transport") == 3
    batch = read(RAW[form], form)
    assert (batch.scanned, batch.skipped) == (6, 3)
    assert [(r.protocol, r.duration_us, r.byte_count) for r in batch.records] == [
        ("TCP", 50_002, 1660), ("UDP", 20_000, 216), ("ICMP", 15_000, 56)]


def test_json_durations_equal_the_tsv_ones_after_rounding(read):
    assert b'"duration":0.019999980926513672' in RAW["json"]
    assert read(RAW["json"], "json").records == read(RAW["tsv"], "tsv").records


@BOTH
def test_the_count_is_in_the_summary_the_run_record_and_the_hud_report(command, tmp_path, form):
    code, summary, record = command(RAW[form], form)
    assert (code, summary["status"], summary["accepted_records"]) == (0, "complete", 3)
    for item in (summary, record):
        assert (item["scanned_records"], item["skipped_unsupported_records"]) == (6, 3)
        assert item["source_quality"]["completeness"] == "other_protocols_left_out"
    shown = load_offline_projection(tmp_path / "run")
    assert shown["run"]["skipped_unsupported_records"] == 3
    assert shown["limitations"][0].startswith("3 of 6 flow records are of kinds MEGALODON does not read.")
    assert "not complete coverage" in shown["limitations"][0]


@BOTH
def test_a_log_with_nothing_else_fails_and_says_so(command, read, tmp_path, form):
    batch = read(only_other(form), form)
    assert (batch.records, batch.scanned, batch.skipped) == ((), 3, 3)
    code, summary, record = command(only_other(form), form)
    assert code == 1
    for item in (summary, record):
        assert (item["status"], item["failure_code"]) == ("failed", "ONLY_OTHER_PROTOCOLS")
        assert (item["accepted_records"], item["scanned_records"], item["skipped_unsupported_records"]) == (0, 3, 3)
    assert {path.name for path in (tmp_path / "run").iterdir()} == {"manifest.json"}


@BOTH
def test_a_log_with_no_other_protocol_reports_as_before(command, form):
    lines = RAW[form].splitlines(keepends=True)
    code, summary, record = command(b"".join(x for x in lines if b"unknown_transport" not in x), form)
    assert code == 0 and "skipped_unsupported_records" not in summary
    assert record["source_quality"]["completeness"] == "not_attested"


@BOTH
@pytest.mark.parametrize("old, new, error", [
    (b"198.51.100.20", b"198.51.100.999", "INVALID_ADDRESS"),
    (b"OTH", b"ODD", "INVALID_FLOW"),
    (b"unknown_transport", b"sctp", "UNSUPPORTED_ZEEK_PROTOCOL"),
    (b"unknown_transport", b"UNKNOWN_TRANSPORT", "UNSUPPORTED_ZEEK_PROTOCOL"),
    ({"json": b'"orig_pkts":1', "tsv": b"\t1\t92\t"}, {"json": b'"orig_pkts":2147483648', "tsv": b"\t2147483648\t92\t"}, "INVALID_INTEGER"),
    ({"json": b'"ip_proto":50', "tsv": b"\t50\n"}, {"json": b'"ip_proto":300', "tsv": b"\t300\n"}, "INVALID_INTEGER"),
    ({"json": b'"ts":1767232850.0', "tsv": b"1767232850.000000"},
     {"json": b'"ts":4102444800', "tsv": b"4102444800.000000"}, "INVALID_TIME"),
])
def test_a_left_out_flow_with_any_bad_field_refuses_the_file(read, form, old, new, error):
    old, new = (x[form] if type(x) is dict else x for x in (old, new))
    lines = RAW[form].splitlines(keepends=True)
    at = next(n for n, line in enumerate(lines) if b"unknown_transport" in line and b"92" in line)   # the ESP flow
    assert old in lines[at]
    lines[at] = lines[at].replace(old, new, 1)
    with pytest.raises(OfflineError, match=f"^{error}$"):
        read(b"".join(lines), form)


@BOTH
def test_left_out_flows_count_toward_the_record_limit(read, form):
    assert read(RAW[form], form, Limits(records=6)).scanned == 6
    with pytest.raises(OfflineError, match=r"^RECORD_LIMIT$"):
        read(RAW[form], form, Limits(records=5))


def test_a_header_after_a_left_out_flow_is_still_a_schema_change(read):
    lines = only_other("tsv").splitlines(keepends=True)
    fields = next(line for line in lines if line.startswith(b"#fields"))
    with pytest.raises(OfflineError, match=r"^(ZEEK_SCHEMA_CHANGED|INVALID_ZEEK_HEADER)$"):
        read(b"".join([*lines[:-1], fields, lines[-1]]), "tsv")


@pytest.mark.parametrize("value, cut, rounded", [
    ("0.019999980926513672", 19_999, 20_000), ("0.0000004", 0, 0), ("0.0000005", 0, 1), ("0.0000014999", 1, 1),
    ("9.5367431640625e-7", 0, 1), ("604799.9999994", 604_799_999_999, 604_799_999_999),
])
def test_rounding_is_to_the_nearest_microsecond_and_cutting_is_the_default(value, cut, rounded):
    assert seconds_us(Decimal(value), 604800) == cut
    assert seconds_us(Decimal(value), 604800, nearest=True) == rounded


@pytest.mark.parametrize("value", ["604800", "604799.9999995", "604799.999999999999"])
def test_a_duration_at_the_limit_is_refused_after_rounding_too(read, value):
    raw = RAW["json"].replace(b"0.019999980926513672", value.encode())
    with pytest.raises(OfflineError, match=r"^INVALID_TIME$"):
        read(raw, "json")


def test_start_times_are_still_cut_off_below_the_year_2100():
    assert common.timestamp(Decimal("4102444799.9999999")).microsecond == 999_999


def test_the_profile_readers_rows_still_refuse():
    with pytest.raises(OfflineError, match=r"^UNSUPPORTED_ZEEK_PROTOCOL$"):
        zeek._tsv_records(iter(RAW["tsv"].decode().splitlines()), Limits())
    for line in RAW["json"].splitlines():
        if b"unknown_transport" in line:
            with pytest.raises(OfflineError, match=r"^UNSUPPORTED_ZEEK_PROTOCOL$"):
                zeek.parse_flow(zeek.json_object(line.decode()))


def test_the_hud_names_the_left_out_count_only_when_there_is_one():
    from megalodon.dashboard_assets import DASHBOARD_JS
    assert "...(run.skipped_unsupported_records ? [fact('Records left out'," in DASHBOARD_JS
