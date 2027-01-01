"""The Zeek 8.0.12 profile against logs one container build really wrote. Never starts Zeek."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import struct
import sys

import pytest
from jsonschema import Draft202012Validator

from megalodon import zeek_install
from megalodon.offline import zeek_profile as profile
from megalodon.offline.common import OfflineError
from tools import zeek_made_up_traffic as traffic

CONTRACT = Path(__file__).parents[1] / "contracts" / "zeek-conn-log" / "v1"
NEW, OLD = CONTRACT / "producer-8.0.12", CONTRACT / "producer"
ADMISSIONS = {item["format"]: item for item in json.loads((NEW / "fixtures" / "admissions.json").read_text())}
LOGS = {"json": "native.jsonl", "tsv": "native.tsv"}
NAME = "zeek-8.0.12-conn-json-tsv-v1"

linux_only = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux descriptor-relative input")


def digest(raw: bytes) -> str:
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def load(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


@pytest.fixture
def read(tmp_path, monkeypatch):
    monkeypatch.setattr(profile, "require_unprivileged_linux", lambda: None)
    tmp_path.chmod(0o700)

    def reader(raw: bytes, admission: dict):
        source = tmp_path / "conn.log"
        source.write_bytes(raw)
        source.chmod(0o600)
        return profile.read_completed_conn(str(tmp_path), "conn.log", admission=admission)
    return reader


def test_every_pin_comes_from_one_recorded_build():
    build, pins = load(NEW / "build.json"), profile.PROFILES[NAME]
    assert build["status"] == "NOT QUALIFIED"
    assert build["archive"]["sha256"] == pins["source_archive_digest"] == "sha256:" + zeek_install.DIGEST
    assert build["binary_sha256"] == pins["binary_digest"]
    assert pins["declared_version"] == zeek_install.VERSION == "8.0.12"
    assert digest((NEW / "configuration.json").read_bytes()) == pins["configuration_digest"]
    for name, entry in build["logs"].items():
        raw = (NEW / "fixtures" / name).read_bytes()
        assert (digest(raw), len(raw)) == (entry["sha256"], entry["size_bytes"])
    schema = load(NEW / "schema.json")
    assert "NOT QUALIFIED" in schema["title"]
    constants = {key: value["const"] for key, value in schema["$defs"]["admission"]["properties"].items() if "const" in value}
    assert constants == {"producer_profile": NAME, **pins}
    for admission in ADMISSIONS.values():
        assert not list(Draft202012Validator(schema["$defs"]["admission"]).iter_errors(admission))


def test_the_observed_writer_matches_the_8_0_10_declaration():
    old, new = load(OLD / "configuration.json"), load(NEW / "configuration.json")
    for key in ("field_order", "field_types", "json", "tsv", "use_conn_size_analyzer", "counter_unit"):
        assert new[key] == old[key]
    assert new["build_options_observed_in_cache"] == old["build_options_observed_in_historical_cache"]
    for name in ("native.tsv", "native-other-transports.tsv"):
        lines = (NEW / "fixtures" / name).read_text().splitlines()
        headers = dict(re.split(r"[\t ]", line[1:], maxsplit=1) for line in lines if line.startswith("#"))
        assert headers["fields"].split("\t") == old["field_order"]
        assert headers["types"].split("\t") == old["field_types"]
        assert (headers["separator"], headers["set_separator"], headers["empty_field"], headers["unset_field"]) == (
            "\\x09", ",", "(empty)", "-")
        assert {"open", "close"} <= headers.keys()
    records = [json.loads(line) for line in (NEW / "fixtures" / "native.jsonl").read_text().splitlines()]
    shared = load(OLD / "schema.json")["$defs"]
    validator = Draft202012Validator({"$ref": "#/$defs/profileConnJsonRecord", "$defs": shared})
    for record in records:
        assert list(record) == [name for name in old["field_order"] if name in record]
        assert None not in record.values()
        assert not list(validator.iter_errors(record))


@linux_only
def test_both_native_logs_pass_the_reader_and_differ_only_by_one_json_microsecond(read):
    flows = {}
    for form, name in LOGS.items():
        batch, receipt = read((NEW / "fixtures" / name).read_bytes(), ADMISSIONS[form])
        assert (batch.scanned, receipt["producer_profile"]) == (12, NAME)
        assert receipt["native_qualification"] == "not_run"
        assert receipt["producer_identity_status"] == "operator_declared_unverified"
        flows[form] = sorted(batch.records, key=lambda flow: flow.observed_at)
    # TSV is exact: these are the durations, packets and IP bytes the traffic script wrote.
    assert [(f.protocol, f.duration_us, f.orig_packets, f.resp_packets, f.byte_count) for f in flows["tsv"]] == [
        ("TCP", 80_002, 8, 4, 2980), ("TCP", None, 1, 0, 40), ("TCP", 1, 1, 1, 80), ("TCP", 50_002, 6, 3, 1460),
        ("UDP", 20_000, 1, 1, 256), ("UDP", None, 1, 0, 76), ("UDP", 1, 1, 1, 152), ("UDP", None, 1, 1, 152),
        ("ICMP", 15_000, 1, 1, 56), ("ICMP", 15_000, 1, 1, 96),
        ("ICMP", 15_000, 0, 0, 0),  # cut short by the capture: Zeek counts no packets
        ("UDP", 30_000, 1, 1, 56)]
    # Finding 1 of the contract: cutting Zeek's JSON number to a microsecond can lose one.
    lost = [n for n, (a, b) in enumerate(zip(flows["tsv"], flows["json"], strict=True)) if a != b]
    assert lost == [2, 4, 6, 10, 11]
    for a, b in zip(flows["tsv"], flows["json"], strict=True):
        assert (a.observed_at, a.src_ip, a.dst_ip, a.orig_packets, a.byte_count) == (
            b.observed_at, b.src_ip, b.dst_ip, b.orig_packets, b.byte_count)
        assert (a.duration_us or 0) - (b.duration_us or 0) in (0, 1)


@linux_only
@pytest.mark.parametrize("form,name", [("json", "native-other-transports.jsonl"), ("tsv", "native-other-transports.tsv")])
def test_a_log_with_sctp_or_esp_is_refused_whole(read, form, name):
    raw = (NEW / "fixtures" / name).read_bytes()
    assert raw.count(b"unknown_transport") == 2
    with pytest.raises(OfflineError, match=r"^UNSUPPORTED_ZEEK_PROTOCOL$"):
        read(raw, {**ADMISSIONS[form], "expected_digest": digest(raw), "expected_records": 2})


def test_pins_of_the_two_profiles_cannot_be_mixed(tmp_path):
    old = load(OLD / "fixtures" / "admissions.json")[0]
    assert dict(profile.PROFILES[profile.PRODUCER_PROFILE]) == {key: old[key] for key in profile.PROFILES[NAME]}
    for key in ("producer_profile", *profile.PROFILES[NAME]):
        for base, other in ((ADMISSIONS["json"], old), (old, ADMISSIONS["json"])):
            with pytest.raises(OfflineError, match=r"^ZEEK_PROFILE_MISMATCH$"):
                profile.read_completed_conn(str(tmp_path), "missing", admission={**base, key: other[key]})


def test_the_traffic_script_rebuilds_the_recorded_files_without_contents(tmp_path, capsys):
    assert traffic.main([str(tmp_path / "new")]) == 0
    recorded = load(NEW / "build.json")["traffic"]
    headers = {6: 20, 17: 8, 1: 8, 58: 8, 132: 12, 50: 8}
    for name in ("supported.pcap", "other.pcap"):
        raw = (tmp_path / "new" / name).read_bytes()
        assert digest(raw) == recorded[name]
        at = 24
        while at < len(raw):
            size = struct.unpack_from("<I", raw, at + 8)[0]
            packet, at = raw[at + 16 + 14:at + 16 + size], at + 16 + size
            while packet[0] >> 4 == 4 and packet[9] == 4:
                packet = packet[20:]
            kind, start = (packet[9], 20) if packet[0] >> 4 == 4 else (packet[6], 40)
            assert len(packet) == start + headers[kind]  # the headers, and not one byte more
    with pytest.raises(FileExistsError):
        traffic.main([str(tmp_path / "new")])
