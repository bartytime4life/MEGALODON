"""Decode the retained synthetic corpus against protocol and count oracles."""
import builtins
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import socket
import sqlite3
import struct
import subprocess
import threading

import pytest

from tools import build_lab_traffic_fixtures as corpus


CONTRACT = Path(__file__).resolve().parents[1] / "contracts/lab-traffic/v1"
MANIFEST = json.loads((CONTRACT / "manifest.json").read_text())


def packets(data):
    """Independent, test-only reader for the fixed classic-PCAP profile."""
    assert data[:4] == b"\xd4\xc3\xb2\xa1"
    assert struct.unpack_from("<HHIIII", data, 4) == (2, 4, 0, 0, 65535, 1)
    offset = 24
    previous_time = -1
    while offset < len(data):
        if len(data) - offset < 16:
            raise ValueError("truncated record header")
        seconds, micros, captured, original = struct.unpack_from("<IIII", data, offset)
        assert 0 <= micros < 1_000_000 and captured == original == 60
        timestamp = seconds * 1_000_000 + micros
        assert timestamp > previous_time
        previous_time = timestamp
        offset += 16
        if len(data) - offset < captured:
            raise ValueError("truncated packet data")
        frame = data[offset:offset + captured]
        offset += captured
        yield timestamp, frame


def checksum_valid(data):
    words = struct.unpack(f"!{len(data) // 2}H", data)
    total = sum(words)
    total = (total & 65535) + (total >> 16)
    total = (total & 65535) + (total >> 16)
    return total == 65535


def decode(frame):
    assert len(frame) == 60 and frame[12:14] == b"\x08\x00"
    ip = frame[14:34]
    assert ip[0] == 0x45 and int.from_bytes(ip[2:4], "big") == 40
    assert ip[6:8] == b"\x40\x00" and ip[8] in {63, 64} and ip[9] == 6
    assert checksum_valid(ip)
    source = str(ipaddress.IPv4Address(ip[12:16]))
    destination = str(ipaddress.IPv4Address(ip[16:20]))
    tcp = frame[34:54]
    assert tcp[12] == 0x50 and tcp[18:20] == b"\0\0" and frame[54:] == b"\0" * 6
    pseudo = ip[12:20] + b"\0\x06\0\x14"
    assert checksum_valid(pseudo + tcp)
    sport, dport, seq, ack = struct.unpack_from("!HHII", tcp)
    assert (source, destination) in {
        ("192.0.2.10", "198.51.100.10"), ("198.51.100.10", "192.0.2.10")}
    reverse = source == "198.51.100.10"
    assert frame[:12] == (bytes.fromhex("525400060110525400060101") if reverse
                          else bytes.fromhex("525400060101525400060110"))
    return dict(source_ip=source, destination_ip=destination, source_port=sport,
                destination_port=dport, sequence=seq, acknowledgement=ack,
                tcp_flags=f"0x{tcp[13]:02x}")


def test_retained_packet_and_manifest_bytes_reproduce_exactly():
    rendered = corpus.build_artifacts()
    assert set(rendered) == {"manifest.json", *(row["file"] for row in MANIFEST["fixtures"])}
    assert rendered == {name: (CONTRACT / name).read_bytes() for name in rendered}
    assert len(MANIFEST["fixtures"]) == 5
    assert sum(c["packet_count"] for c in MANIFEST["controls"].values()) == 23
    for row in MANIFEST["fixtures"]:
        data = rendered[row["file"]]
        assert len(data) == row["bytes"] <= 4096
        assert hashlib.sha256(data).hexdigest() == row["sha256"]


def test_rendering_needs_no_file_network_process_thread_or_database(monkeypatch):
    def denied(*args, **kwargs):
        raise AssertionError("effect attempted by the in-memory fixture renderer")

    for owner, name in ((builtins, "open"), (Path, "open"), (os, "open"),
                        (socket, "socket"), (socket, "create_connection"),
                        (subprocess, "Popen"), (subprocess, "run"),
                        (sqlite3, "connect"), (threading.Thread, "start")):
        monkeypatch.setattr(owner, name, denied)
    assert len(corpus.build_artifacts()) == 6


@pytest.mark.parametrize("control,filename,count", [
    ("ordinary_tcp", "ordinary-tcp.pcap", 7),
    ("controlled_syn_fanout", "syn-fanout.pcap", 16),
])
def test_full_controls_have_valid_wire_headers_checksums_and_ledgers(control, filename, count):
    observed = list(packets((CONTRACT / filename).read_bytes()))
    ledger = MANIFEST["controls"][control]["packet_ledger"]
    assert len(observed) == len(ledger) == count
    for ordinal, ((timestamp, frame), row) in enumerate(zip(observed, ledger, strict=True), 1):
        assert row["ordinal"] == ordinal and row["timestamp_us"] == timestamp
        assert row["frame_sha256"] == hashlib.sha256(frame).hexdigest()
        decoded = decode(frame)
        assert all(row[key] == value for key, value in decoded.items())


def test_ordinary_control_completes_one_header_only_connect_close():
    observed = [decode(frame) for _, frame in packets((CONTRACT / "ordinary-tcp.pcap").read_bytes())]
    assert [p["tcp_flags"] for p in observed] == ["0x02", "0x12", "0x10", "0x11", "0x10", "0x11", "0x10"]
    assert [p["sequence"] for p in observed] == [1000, 9000, 1001, 1001, 9001, 9001, 1002]
    assert [p["acknowledgement"] for p in observed] == [0, 1001, 9001, 9001, 1002, 1002, 9002]
    assert {(p["source_port"], p["destination_port"]) for p in observed} == {(40000, 8080), (8080, 40000)}


def test_fanout_is_exactly_sixteen_syns_to_one_documentation_destination():
    observed = [decode(frame) for _, frame in packets((CONTRACT / "syn-fanout.pcap").read_bytes())]
    assert len(observed) == 16
    assert {p["source_ip"] for p in observed} == {"192.0.2.10"}
    assert {p["destination_ip"] for p in observed} == {"198.51.100.10"}
    assert [p["destination_port"] for p in observed] == list(range(20000, 20016))
    assert all(p["tcp_flags"] == "0x02" and p["acknowledgement"] == 0 for p in observed)


@pytest.mark.parametrize("filename,ordinals,omissions", [
    ("ordinary-source-only.pcap", [1, 3, 4, 7], [2, 5, 6]),
    ("ordinary-tail-loss.pcap", [1, 2, 3, 4, 5, 6], [7]),
])
def test_known_omissions_preserve_source_ordinals_and_timestamps(filename, ordinals, omissions):
    full = list(packets((CONTRACT / "ordinary-tcp.pcap").read_bytes()))
    observed = list(packets((CONTRACT / filename).read_bytes()))
    row = next(row for row in MANIFEST["fixtures"] if row["file"] == filename)
    assert observed == [full[i - 1] for i in ordinals]
    assert row["source_packet_count"] == 7 and row["complete_record_count"] == len(ordinals)
    assert row["record_source_ordinals"] == ordinals and row["omitted_source_ordinals"] == omissions
    # The tail-loss file is structurally valid; only the external ledger reveals the omission.
    assert row["partial_record_count"] == 0 and row["native_sensor_observation"] == "NOT_RUN"


def test_truncated_record_is_distinct_from_a_valid_early_ending():
    full = (CONTRACT / "ordinary-tcp.pcap").read_bytes()
    data = (CONTRACT / "ordinary-truncated-record.pcap").read_bytes()
    assert data == full[:-8]
    observed = packets(data)
    for _ in range(6):
        next(observed)
    with pytest.raises(ValueError, match=r"^truncated packet data$"):
        next(observed)
    row = next(row for row in MANIFEST["fixtures"] if row["file"] == "ordinary-truncated-record.pcap")
    assert row["complete_record_count"] == 6 and row["partial_record_count"] == 1
    assert row["truncated_bytes"] == 8 and row["packet_expectation"] == "truncated_record_refuse"


def test_manifest_does_not_claim_capture_authority_native_measurements_or_owner_rights():
    assert MANIFEST["schema"] == "megalodon.lab-traffic/v1"
    assert MANIFEST["evidence"] == "synthetic_only" and MANIFEST["milestone_status"] == "HOLD"
    assert MANIFEST["authority"] and not any(MANIFEST["authority"].values())
    assert MANIFEST["rights"] == dict(origin="project_generated", license="Apache-2.0",
                                     external_capture=False, owner_data=False)
    assert MANIFEST["format"]["application_payload_bytes"] == 0
    assert all(row["native_sensor_observation"] == "NOT_RUN" for row in MANIFEST["fixtures"])


@pytest.mark.parametrize("args", [[], ["--check"]])
def test_default_and_check_modes_never_write(monkeypatch, args):
    def denied(*args, **kwargs):
        raise AssertionError("check attempted to write")

    monkeypatch.setattr(Path, "write_bytes", denied)
    monkeypatch.setattr(Path, "mkdir", denied)
    assert corpus.main(args) == 0


def test_cli_detects_drift_without_repair_and_explicit_write_regenerates(tmp_path, monkeypatch):
    destination = tmp_path / "contract"
    destination.mkdir()
    monkeypatch.setattr(corpus, "CONTRACT", destination)
    with pytest.raises(SystemExit) as error:
        corpus.main([])
    assert error.value.code == 1 and list(destination.iterdir()) == []
    assert corpus.main(["--write"]) == 0
    path = destination / "ordinary-tcp.pcap"
    drifted = path.read_bytes() + b"extra"
    path.write_bytes(drifted)
    with pytest.raises(SystemExit) as error:
        corpus.main(["--check"])
    assert error.value.code == 1 and path.read_bytes() == drifted
    assert corpus.main(["--write"]) == 0 and corpus.main([]) == 0


@pytest.mark.parametrize("kind", ["symlink", "hardlink", "directory", "extra_pcap"])
def test_writer_refuses_unexpected_or_linked_artifacts_before_overwriting(tmp_path, monkeypatch, kind):
    destination = tmp_path / "contract"
    destination.mkdir()
    monkeypatch.setattr(corpus, "CONTRACT", destination)
    outside = tmp_path / "preserved"
    outside.write_bytes(b"preserve")
    target = destination / "manifest.json"
    if kind == "symlink":
        try:
            target.symlink_to(outside)
        except OSError:
            pytest.skip("symlinks unavailable")
    elif kind == "hardlink":
        os.link(outside, target)
    elif kind == "directory":
        target.mkdir()
    else:
        (destination / "unreviewed.pcap").write_bytes(b"preserve")
    with pytest.raises(SystemExit) as error:
        corpus.main(["--write"])
    assert error.value.code == 2 and outside.read_bytes() == b"preserve"
    assert not (destination / "ordinary-tcp.pcap").exists()


@pytest.mark.parametrize("mode", [[], ["--write"]])
def test_cli_refuses_a_symlinked_contract_directory(tmp_path, monkeypatch, mode):
    outside = tmp_path / "preserved"
    outside.mkdir()
    destination = tmp_path / "contract"
    try:
        destination.symlink_to(outside, target_is_directory=True)
    except OSError:
        pytest.skip("symlinks unavailable")
    monkeypatch.setattr(corpus, "CONTRACT", destination)
    with pytest.raises(SystemExit) as error:
        corpus.main(mode)
    assert error.value.code == 2 and list(outside.iterdir()) == []


@pytest.mark.parametrize("args", [["--interface", "eth0"], ["--output", "/tmp/elsewhere"],
                                  ["--target", "8.8.8.8"], ["--write", "--check"]])
def test_cli_accepts_no_interface_target_output_path_or_ambiguous_mode(args):
    with pytest.raises(SystemExit) as error:
        corpus.main(args)
    assert error.value.code == 2
