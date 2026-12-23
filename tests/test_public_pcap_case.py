from datetime import datetime, timedelta, timezone
import hashlib
import io
import json
from pathlib import Path
import struct
import sys

import pytest

from megalodon.accuracy_receipt import build_receipt

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import public_pcap_case  # noqa: E402

T0 = datetime(2021, 3, 1, 14, 0, tzinfo=timezone.utc)
MAC = b"\x52\x54\x00\x00\x00\x02\x52\x54\x00\x00\x00\x01\x08\x00"


def _ipv4(src, dst, proto, body):
    return MAC + struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(body), 0, 0, 64, proto, 0,
                             bytes(map(int, src.split("."))), bytes(map(int, dst.split(".")))) + body


def _syn(src, dst, dport):
    return _ipv4(src, dst, 6, struct.pack("!HHIIBBHHH", 40000, dport, 1, 0, 0x50, 0x02, 1024, 0, 0))


def _dns(src, dst, name):
    q = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0\x00\x01\x00\x01"
    payload = struct.pack("!HHHHHH", 7, 0x0100, 1, 0, 0, 0) + q
    return _ipv4(src, dst, 17, struct.pack("!HHHH", 40001, 53, 8 + len(payload), 0) + payload)


def _pcap(packets):
    out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for at, frame in packets:
        stamp = at.timestamp()
        out += struct.pack("<IIII", int(stamp), round((stamp % 1) * 1_000_000), len(frame), len(frame)) + frame
    return out


def _capture():
    packets = []
    # 14:00-14:01: 10.0.0.5 scans 40 ports on 10.0.0.9; 10.0.0.7 does routine DNS.
    for i in range(40):
        packets.append((T0 + timedelta(milliseconds=50 * i), _syn("10.0.0.5", "10.0.0.9", 1000 + i)))
    for i in range(5):
        packets.append((T0 + timedelta(seconds=10 + i), _dns("10.0.0.7", "10.0.0.1", "example.com")))
    # 14:05-14:06: 10.0.0.8 exfiltrates over long DNS names.
    for i in range(5):
        name = f"{'a' * 60}.{i}.exfil.example"
        packets.append((T0 + timedelta(minutes=5, seconds=i), _dns("10.0.0.8", "10.0.0.1", name)))
    packets.append((T0 + timedelta(hours=2), _syn("10.0.0.3", "10.0.0.4", 22)))
    return _pcap(packets)


def _plan(**changes):
    plan = {
        "schema": "megalodon-public-label-plan-v1",
        "corpus_id": "example-public-day1",
        "source": {"name": "Example public set", "url": "https://example.org/dataset", "license": "CC BY 4.0",
                   "citation": "Author, Example public set, 2026.",
                   "labels_basis": "The dataset's published attack schedule."},
        "population": "Two windows from day 1 of an example public capture.",
        "labelling_rules": ["Labels copied from the dataset's schedule before replay."],
        "labeller": "test",
        "windows": [
            {"id": "scan-window", "start": "2021-03-01T09:00:00-05:00", "end": "2021-03-01T09:01:00-05:00",
             "hosts": ["10.0.0.5/32"], "labels": {"PORT_SCAN": "positive", "DNS_TUNNELING": "negative"}},
            {"id": "exfil-window", "start": "2021-03-01T14:05:00Z", "end": "2021-03-01T14:06:00Z",
             "labels": {"DNS_TUNNELING": "positive", "PORT_SCAN": "negative"}, "note": "Heavy exfiltration."},
        ],
    }
    plan.update(changes)
    return json.dumps(plan).encode()


def _write(tmp_path, plan=None, capture=None):
    (tmp_path / "plan.json").write_bytes(plan or _plan())
    (tmp_path / "day1.pcap").write_bytes(capture or _capture())
    return public_pcap_case.main([str(tmp_path / "plan.json"), str(tmp_path / "day1.pcap"), str(tmp_path / "corpus")])


def test_windows_become_scoreable_public_cases(tmp_path, capsys):
    assert _write(tmp_path) == 0
    printed = json.loads(capsys.readouterr().out)
    assert printed["cases"] == {"scan-window": 40, "exfil-window": 5}
    assert printed["in_no_window"] == 6  # routine DNS (filtered by host) and the late packet
    manifest = json.loads((tmp_path / "corpus" / "manifest.json").read_text())
    assert manifest["origin"] == "public_labelled"
    assert manifest["source"]["archive_sha256"] == hashlib.sha256(_capture()).hexdigest()
    receipt = build_receipt(source_commit="a" * 40, source_tree="b" * 40, corpus=tmp_path / "corpus")
    assert receipt["corpus"]["source"]["license"] == "CC BY 4.0"
    rules = receipt["results"]["rules"]
    assert rules["PORT_SCAN"]["matrix"] == {"true_positive": 1, "false_positive": 0, "false_negative": 0,
                                            "true_negative": 1}
    assert rules["DNS_TUNNELING"]["matrix"]["true_positive"] == 1


def test_an_existing_corpus_is_never_added_to(tmp_path, capsys):
    assert _write(tmp_path) == 0
    before = (tmp_path / "corpus" / "manifest.json").read_bytes()
    assert _write(tmp_path) == 2
    assert "CORPUS_DIR_EXISTS" in capsys.readouterr().err
    assert (tmp_path / "corpus" / "manifest.json").read_bytes() == before


@pytest.mark.parametrize("plan, code", [
    (_plan(source={"name": "x", "url": "https://x.org", "license": "x", "citation": "x", "labels_basis": "x",
                   "archive_sha256": "0" * 64}), "INVALID_SOURCE"),
    (_plan(windows=[{"id": "w", "start": "2021-03-01T14:00:00", "end": "2021-03-01T14:01:00Z",
                     "labels": {"PORT_SCAN": "positive"}}]), "WINDOW_TIME_NEEDS_ZONE"),
    (_plan(windows=[{"id": "w", "start": "2021-03-01T14:01:00Z", "end": "2021-03-01T14:00:00Z",
                     "labels": {"PORT_SCAN": "positive"}}]), "INVALID_WINDOW_RANGE"),
    (_plan(windows=[{"id": "w", "start": "2021-03-01T14:00:00Z", "end": "2021-03-01T14:01:00Z",
                     "labels": {"PORT_SCAN": "maybe"}}]), "INVALID_LABELS"),
    (_plan(windows=[{"id": "w", "start": "2021-03-01T20:00:00Z", "end": "2021-03-01T20:01:00Z",
                     "labels": {"PORT_SCAN": "negative"}}]), "WINDOW_EMPTY:w"),
    (_plan(source={"name": "x", "url": "ftp://x.org", "license": "x", "citation": "x", "labels_basis": "x"}),
     "MANIFEST_REFUSED:INVALID_SOURCE"),
])
def test_bad_plans_are_refused_and_nothing_is_written(tmp_path, capsys, plan, code):
    assert _write(tmp_path, plan=plan) == 2
    assert json.loads(capsys.readouterr().err)["code"] == code
    assert not (tmp_path / "corpus").exists()


@pytest.mark.parametrize("plan", [
    # A duplicate label must not quietly turn a positive window negative (or back).
    _plan().replace(b'"PORT_SCAN": "positive"', b'"PORT_SCAN": "positive", "PORT_SCAN": "negative"'),
    _plan().replace(b'"labeller": "test"', b'"labeller": "test", "labeller": "other"'),
    _plan().replace(b'"id": "scan-window"', b'"id": "scan-window", "id": "exfil-window"'),
], ids=["window-label", "top-level", "window-id"])
def test_duplicate_plan_keys_are_refused_and_nothing_is_written(tmp_path, capsys, plan):
    assert plan != _plan()
    assert _write(tmp_path, plan=plan) == 2
    assert json.loads(capsys.readouterr().err)["code"] == "DUPLICATE_FIELD"
    assert not (tmp_path / "corpus").exists()


def test_pcapng_and_truncated_captures_are_refused(tmp_path, capsys):
    assert _write(tmp_path, capture=b"\x0a\x0d\x0d\x0a" + b"\0" * 40) == 2
    assert "PCAPNG_NOT_SUPPORTED" in capsys.readouterr().err
    with pytest.raises(public_pcap_case.PublicCaseError, match="CAPTURE_TRUNCATED"):
        public_pcap_case.cut(public_pcap_case.load_plan(_plan()), io.BytesIO(_capture()[:-3]))
