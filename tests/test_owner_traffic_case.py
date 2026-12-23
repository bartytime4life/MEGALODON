from datetime import timedelta
import io
import json
from pathlib import Path
import stat
import sys
from types import SimpleNamespace

import pytest

from megalodon.accuracy_receipt import build_receipt

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tests"))
import owner_traffic_case as owner  # noqa: E402
from test_public_pcap_case import T0, _dns, _pcap, _syn  # noqa: E402

SECRET = "private-name-on-the-owners-network"


def _scan(step, ports=40):
    return [(T0 + timedelta(seconds=step * i), _syn("192.168.1.5", "192.168.1.9", 8000 + i)) for i in range(ports)]


def _ordinary():
    return [(T0 + timedelta(seconds=30 * i), _dns("192.168.1.5", "192.168.1.1", f"{SECRET}.example"))
            for i in range(4)] + [(T0 + timedelta(minutes=5), _syn("192.168.1.5", "203.0.113.4", 443))]


def _run(tmp_path, monkeypatch, *, dropped=0, **captures):
    run = tmp_path / "run"
    run.mkdir()
    packets = {"ordinary-use": _ordinary(), "fast-scan": _scan(0.05), "slow-scan": _scan(1.0),
               **{name.replace("_", "-"): value for name, value in captures.items()}}
    for case_id, items in packets.items():
        monkeypatch.setattr(sys, "stdin", SimpleNamespace(buffer=io.BytesIO(_pcap(items))))
        assert owner.main(["record", case_id, str(run)]) == 0
        (run / f"{case_id}.txt").write_text(
            f"tcpdump: listening on eth0\n{len(items)} packets captured\n{len(items)} packets received by filter\n"
            f"{dropped} packets dropped by kernel\n")
    return run


def _build(run, corpus):
    return owner.main(["build", str(run), str(corpus), "--owner-authorized"])


def test_three_recordings_become_a_scored_owner_receipt_with_a_hit_a_miss_and_measured_loss(tmp_path, monkeypatch):
    run = _run(tmp_path, monkeypatch, dropped=2)
    assert _build(run, tmp_path / "corpus") == 0
    receipt = build_receipt(source_commit="a" * 40, source_tree="b" * 40, corpus=tmp_path / "corpus")
    assert receipt["corpus"]["origin"] == "owner_authorized_real"
    assert "source" not in receipt["corpus"]
    fired = {case["id"]: case["findings"]["PORT_SCAN"] for case in receipt["results"]["cases"]}
    assert fired == {"ordinary-use": 0, "fast-scan": 1, "slow-scan": 0}  # the slow scan is an honest miss
    assert receipt["results"]["loss"]["declared_capture_loss"]["dropped_packets"] == 6
    text = json.dumps(receipt)
    assert "192.168." not in text and "203.0.113." not in text


def test_recordings_are_private_and_hold_no_packet_text(tmp_path, monkeypatch):
    run = _run(tmp_path, monkeypatch)
    for path in run.glob("*.jsonl"):
        assert SECRET.encode() not in path.read_bytes()
        if sys.platform != "win32":
            assert stat.S_IMODE(path.stat().st_mode) == 0o600


def _refused(capsys):
    return json.loads(capsys.readouterr().err)["code"]


def test_a_scan_that_did_not_happen_is_refused(tmp_path, monkeypatch, capsys):
    run = _run(tmp_path, monkeypatch, fast_scan=_scan(0.05, ports=owner.MIN_SCAN_PORTS - 1))
    assert _build(run, tmp_path / "corpus") == 2
    assert _refused(capsys) == "SCAN_NOT_SEEN:fast-scan"
    assert not (tmp_path / "corpus").exists()


@pytest.mark.parametrize(("text", "code"), [
    ("tcpdump: eth0: You don't have permission\n", "NO_TCPDUMP_COUNTS:ordinary-use"),
    ("5 packets captured\n5 packets received by filter\n", "NO_TCPDUMP_COUNTS:ordinary-use"),
    ("1 packet captured\n1 packet received by filter\n0 packets dropped by kernel\n", "COUNTS_DISAGREE:ordinary-use"),
    ("999 packets captured\n999 packets received by filter\n0 packets dropped by kernel\n",
     "COUNTS_DISAGREE:ordinary-use"),  # a longer recording's log must not lend this one its loss
])
def test_unknown_or_mismatched_capture_loss_is_refused(tmp_path, monkeypatch, capsys, text, code):
    run = _run(tmp_path, monkeypatch)
    (run / "ordinary-use.txt").write_text(text)
    assert _build(run, tmp_path / "corpus") == 2
    assert _refused(capsys) == code


def test_interface_drops_count_as_loss(tmp_path, monkeypatch):
    run = _run(tmp_path, monkeypatch)
    with (run / "slow-scan.txt").open("a") as handle:
        handle.write("3 packets dropped by interface\n")
    manifest, _files = owner.build(run)
    assert manifest["capture_loss"]["dropped_packets"] == 3


def test_a_recording_is_never_replaced_and_a_failed_one_leaves_nothing(tmp_path, monkeypatch, capsys):
    run = _run(tmp_path, monkeypatch)
    before = (run / "fast-scan.jsonl").read_bytes()
    monkeypatch.setattr(sys, "stdin", SimpleNamespace(buffer=io.BytesIO(_pcap(_ordinary()))))
    assert owner.main(["record", "fast-scan", str(run)]) == 2
    assert _refused(capsys) == "ALREADY_RECORDED"
    assert (run / "fast-scan.jsonl").read_bytes() == before
    empty = tmp_path / "empty"
    empty.mkdir()
    for data, code in ((b"", "CAPTURE_NOT_PCAP"), (_pcap([]), "NOTHING_RECORDED"),
                       (_pcap(_ordinary())[:-3], "CAPTURE_TRUNCATED")):
        monkeypatch.setattr(sys, "stdin", SimpleNamespace(buffer=io.BytesIO(data)))
        assert owner.main(["record", "fast-scan", str(empty)]) == 2
        assert _refused(capsys) == code
        assert list(empty.iterdir()) == []


def test_build_needs_the_owners_word_and_a_new_directory(tmp_path, monkeypatch, capsys):
    run = _run(tmp_path, monkeypatch)
    with pytest.raises(SystemExit):
        owner.main(["build", str(run), str(tmp_path / "corpus")])
    assert _build(run, tmp_path / "corpus") == 0
    capsys.readouterr()
    assert _build(run, tmp_path / "corpus") == 2
    assert _refused(capsys) == "CORPUS_DIR_EXISTS"


def test_skipped_packets_still_match_tcpdumps_count(tmp_path, monkeypatch):
    arp = b"\xff" * 6 + b"\x52\x54\x00\x00\x00\x01" + b"\x08\x06" + b"\x00" * 28
    run = _run(tmp_path, monkeypatch, ordinary_use=[*_ordinary(), (T0 + timedelta(minutes=6), arp)])
    manifest, _files = owner.build(run)
    assert manifest["cases"][0]["records"] == 5  # six packets captured, one of them not IPv4


def test_a_recording_without_its_packet_total_is_refused(tmp_path, monkeypatch, capsys):
    run = _run(tmp_path, monkeypatch)
    (run / "fast-scan.count").unlink()
    assert _build(run, tmp_path / "corpus") == 2
    assert _refused(capsys) == "FILE_UNREADABLE"


def test_a_scan_that_negotiates_ecn_is_seen(tmp_path, monkeypatch):
    def ecn(frame):
        return frame[:47] + bytes([frame[47] | 0xC0]) + frame[48:]  # SYN with ECE and CWR
    run = _run(tmp_path, monkeypatch, fast_scan=[(at, ecn(frame)) for at, frame in _scan(0.05)])
    assert b'"tcp_flags":["CWR","ECE","SYN"]' in (run / "fast-scan.jsonl").read_bytes()
    assert _build(run, tmp_path / "corpus") == 0
