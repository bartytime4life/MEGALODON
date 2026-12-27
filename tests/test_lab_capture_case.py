from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import struct
import sys

import pytest

from megalodon.accuracy_receipt import build_receipt

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import lab_capture_case  # noqa: E402
import lab_runner  # noqa: E402

SCENARIO = ROOT / "contracts" / "lab-scenarios" / "v1" / "edge-sweep.json"
EXAMPLE = ROOT / "contracts" / "lab-scenarios" / "v1" / "lab-config.example.json"
AUTH = {"by": "owner", "date": "2026-12-15", "statement": "My own isolated lab network."}
T0 = datetime(2026, 12, 20, 18, 0, tzinfo=timezone.utc)


def _checksum_free_ipv4(src, dst, proto, body):
    header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(body), 0, 0, 64, proto, 0,
                         bytes(map(int, src.split("."))), bytes(map(int, dst.split("."))))
    return header + body


def _tcp(src, dst, sport, dport, flags):
    body = struct.pack("!HHIIBBHHH", sport, dport, 1, 0, 0x50, flags, 1024, 0, 0)
    return b"\x52\x54\x00\x00\x00\x02\x52\x54\x00\x00\x00\x01\x08\x00" + _checksum_free_ipv4(src, dst, 6, body)


def _dns(src, dst, name):
    q = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0\x00\x01\x00\x01"
    payload = struct.pack("!HHHHHH", 7, 0x0100, 1, 0, 0, 0) + q
    body = struct.pack("!HHHH", 40000, 53, 8 + len(payload), 0) + payload
    return b"\x52\x54\x00\x00\x00\x02\x52\x54\x00\x00\x00\x01\x08\x00" + _checksum_free_ipv4(src, dst, 17, body)


def _pcap(packets):
    out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for at, frame in packets:
        stamp = at.timestamp()
        out += struct.pack("<IIII", int(stamp), round((stamp % 1) * 1_000_000), len(frame), len(frame)) + frame
    return out


@pytest.fixture
def run(tmp_path):
    raw = json.loads(EXAMPLE.read_text())
    raw["owner_authorization"] = AUTH
    (tmp_path / "lab.json").write_text(json.dumps(raw))
    config = (tmp_path / "lab.json").read_bytes()
    run_dir = tmp_path / "run"
    lab_runner.plan(SCENARIO.read_bytes(), SCENARIO.name, config, "scan-40-ports-fast", run_dir)
    digest = lab_runner._sha256((run_dir / "labels.json").read_bytes())
    sent = [json.dumps({"at": (T0 + timedelta(milliseconds=100 * i)).isoformat(), "kind": "syn",
                        "dst": "10.77.0.20", "dst_port": 1000 + i, "outcome": "sent"}) for i in range(40)]
    (run_dir / "sent-10.77.0.10.jsonl").write_text("\n".join(sent) + "\n")
    packets = [(T0 + timedelta(milliseconds=100 * i + 1), _tcp("10.77.0.10", "10.77.0.20", 30000, 1000 + i, 0x02))
               for i in range(40)]
    packets += [(T0 + timedelta(milliseconds=100 * i + 2), _tcp("10.77.0.20", "10.77.0.10", 1000 + i, 30000, 0x14))
                for i in range(40)]
    packets.append((T0 + timedelta(seconds=1), _tcp("10.77.0.10", "8.8.8.8", 30001, 443, 0x02)))  # not lab
    packets.append((T0 - timedelta(minutes=5), _tcp("10.77.0.10", "10.77.0.20", 30002, 22, 0x02)))  # before
    packets.append((T0 + timedelta(seconds=2), _dns("10.77.0.11", "10.77.0.53", "abcdef.lab.test")))
    packets.sort(key=lambda p: p[0])
    return run_dir, config, digest, _pcap(packets)


def test_capture_becomes_a_real_case_the_receipt_scores(run, tmp_path):
    run_dir, config, digest, capture = run
    case = lab_capture_case.build_case(run_dir, capture, config, digest)
    assert case["rows"] == 81
    assert case["skipped"] == {"outside_window": 1, "outside_lab": 1, "not_ipv4": 0}
    rows = [json.loads(line) for line in case["body"].decode().splitlines()]
    assert {tuple(r["tcp_flags"]) for r in rows if r["protocol"] == "TCP"} == {("SYN",), ("ACK", "RST")}
    assert [r["dns_query_length"] for r in rows if r["protocol"] == "DNS"] == [15]
    corpus = tmp_path / "corpus"
    manifest = lab_capture_case.add_to_corpus(corpus, case, {"status": "declared", "dropped_packets": 0,
                                                             "basis": "tcpdump: 0 packets dropped by kernel"})
    assert manifest["origin"] == "owner_authorized_real"
    assert manifest["cases"][0]["labels"]["PORT_SCAN"] == "positive"
    receipt = build_receipt(source_commit="a" * 40, source_tree="b" * 40, corpus=corpus)
    assert receipt["results"]["rules"]["PORT_SCAN"]["matrix"]["true_positive"] == 1
    assert receipt["results"]["loss"]["rows_refused_by_admission"] == 0
    with pytest.raises(lab_capture_case.CaseError, match="CASE_ALREADY_IN_CORPUS"):
        lab_capture_case.add_to_corpus(corpus, case, {"status": "declared", "dropped_packets": 0, "basis": "x"})


def test_refuses_edited_labels_and_missing_logs(run):
    run_dir, config, digest, capture = run
    with pytest.raises(lab_capture_case.CaseError, match="LABELS_DIGEST"):
        lab_capture_case.build_case(run_dir, capture, config, "0" * 64)
    (run_dir / "sent-10.77.0.10.jsonl").unlink()
    with pytest.raises(lab_capture_case.CaseError, match="SENT_LOG_MISSING"):
        lab_capture_case.build_case(run_dir, capture, config, digest)


def test_refuses_pcapng_and_truncated_captures(run):
    run_dir, config, digest, capture = run
    with pytest.raises(lab_capture_case.CaseError, match="PCAPNG_NOT_SUPPORTED"):
        lab_capture_case.build_case(run_dir, b"\x0a\x0d\x0d\x0a" + capture[4:], config, digest)
    with pytest.raises(lab_capture_case.CaseError, match="CAPTURE_TRUNCATED"):
        lab_capture_case.build_case(run_dir, capture[:-3], config, digest)


def test_refuses_mixed_capture_loss_in_one_corpus(run, tmp_path):
    run_dir, config, digest, capture = run
    case = lab_capture_case.build_case(run_dir, capture, config, digest)
    lab_capture_case.add_to_corpus(tmp_path / "c", case, {"status": "not_recorded"})
    case["id"], case["file"] = "other", "other.jsonl"
    with pytest.raises(lab_capture_case.CaseError, match="CAPTURE_LOSS_MIXED"):
        lab_capture_case.add_to_corpus(tmp_path / "c", case, {"status": "declared", "dropped_packets": 1, "basis": "b"})


def test_refuses_an_interrupted_or_failed_run(run):
    run_dir, config, digest, capture = run
    log = run_dir / "sent-10.77.0.10.jsonl"
    lines = log.read_text().splitlines()
    log.write_text("\n".join(lines[:1]) + "\n")
    with pytest.raises(lab_capture_case.CaseError, match="RUN_INCOMPLETE"):
        lab_capture_case.build_case(run_dir, capture, config, digest)
    for failure in ('"tool_failed"', '"no_connection"'):
        log.write_text("\n".join(lines[:-1] + [lines[-1].replace('"sent"', failure)]) + "\n")
        with pytest.raises(lab_capture_case.CaseError, match="RUN_HAD_FAILED_SENDS"):
            lab_capture_case.build_case(run_dir, capture, config, digest)


def test_backwards_timestamps_are_clamped_so_no_row_is_lost(run, tmp_path):
    run_dir, config, digest, capture = run
    records, offset = [], 24
    while offset < len(capture):
        size = struct.unpack("<I", capture[offset + 8:offset + 12])[0]
        records.append(capture[offset:offset + 16 + size])
        offset += 16 + size
    reversed_capture = capture[:24] + b"".join(reversed(records))
    case = lab_capture_case.build_case(run_dir, reversed_capture, config, digest)
    assert case["clamped"] > 0
    lab_capture_case.add_to_corpus(tmp_path / "c", case, {"status": "not_recorded"})
    receipt = build_receipt(source_commit="a" * 40, source_tree="b" * 40, corpus=tmp_path / "c")
    assert receipt["results"]["loss"]["rows_refused_by_detector"] == 0


def test_refuses_a_case_too_large_for_the_receipt(run, monkeypatch):
    run_dir, config, digest, capture = run
    monkeypatch.setattr(lab_capture_case, "MAX_CASE_BYTES", 1000)
    with pytest.raises(lab_capture_case.CaseError, match="CASE_TOO_LARGE"):
        lab_capture_case.build_case(run_dir, capture, config, digest)


def test_row_limit_is_enforced_while_reading(run, monkeypatch):
    run_dir, config, digest, capture = run
    monkeypatch.setattr(lab_capture_case, "MAX_CASE_ROWS", 10)
    with pytest.raises(lab_capture_case.CaseError, match="CASE_TOO_LARGE"):
        lab_capture_case.build_case(run_dir, capture, config, digest)


def test_a_full_corpus_is_left_scoreable(run, tmp_path, monkeypatch):
    run_dir, config, digest, capture = run
    case = lab_capture_case.build_case(run_dir, capture, config, digest)
    corpus = tmp_path / "c"
    lab_capture_case.add_to_corpus(corpus, case, {"status": "not_recorded"})
    before = (corpus / "manifest.json").read_bytes()
    monkeypatch.setattr(lab_capture_case, "MAX_MANIFEST_BYTES", len(before) + 10)
    case["id"], case["file"] = "second", "second.jsonl"
    with pytest.raises(lab_capture_case.CaseError, match="CORPUS_FULL"):
        lab_capture_case.add_to_corpus(corpus, case, {"status": "not_recorded"})
    assert (corpus / "manifest.json").read_bytes() == before and not (corpus / "second.jsonl").exists()


def _icmp(src, dst, filler):
    body = struct.pack("!BBHHH", 8, 0, 0, 1, 1) + b"\0" * filler
    return b"\x52\x54\x00\x00\x00\x02\x52\x54\x00\x00\x00\x01\x08\x00" + _checksum_free_ipv4(src, dst, 1, body)


def test_an_icmp_packet_becomes_an_icmp_row_the_tunnel_rule_can_read():
    # The real capture builder must name ICMP so the sweep and tunnel rules see it, not leave it a bare IP row.
    row = lab_capture_case._event(T0, _icmp("10.77.0.10", "10.88.0.200", 300)[14:], 342, "lab")
    assert row["protocol"] == "ICMP" and "src_port" not in row and "dst_port" not in row


def test_the_outside_view_is_carried_into_an_owner_authorized_corpus(tmp_path):
    # A minimal real case that declares the lab-only outside view; the corpus and receipt must carry it.
    body = (json.dumps({"byte_count": 1500, "dst_ip": "10.88.0.200", "interface": "lab", "metadata": {},
                        "observed_at": T0.isoformat().replace("+00:00", "Z"), "protocol": "TCP",
                        "src_ip": "10.77.0.20", "src_port": 40000, "dst_port": 443,
                        "tcp_flags": ["ACK", "PSH"]}) + "\n").encode()
    view = {"inside": ["10.77.0.0/24"], "outside": "10.88.0.0/24", "lab_id": "lab",
            "lab_config_sha256": "a" * 64}
    case = {"id": "exfil-1", "file": "exfil-1.jsonl", "body": body, "labels": {"DATA_EXFILTRATION": "positive"},
            "note": "n", "lab_id": "lab", "window_end": T0, "rows": 1, "skipped": {}, "clamped": 0, "lab_view": view}
    corpus = tmp_path / "corpus"
    manifest = lab_capture_case.add_to_corpus(corpus, case, {"status": "not_recorded"})
    assert manifest["lab_view"] == view
    receipt = build_receipt(source_commit="a" * 40, source_tree="b" * 40, corpus=corpus)
    assert receipt["lab_view"]["outside"] == "10.88.0.0/24"
    # With the outside view in effect, the inside->outside upload is a row the exfiltration rule examines; without
    # it the lab-to-lab packet would be two inside hosts and never looked at.
    case_scored = receipt["results"]["cases"][0]
    assert case_scored["rows_replayed"] == 1 and case_scored["rows_examined"]["DATA_EXFILTRATION"] == 1
