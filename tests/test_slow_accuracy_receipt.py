"""Labelled receipts for the slow-attack and beacon threat rules (issue #1418), over labelled-slow-v1."""
import bz2
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys

import pytest

from megalodon import evaluation
from megalodon.accuracy_receipt import CHECK_RULES, DETECTOR_RULES, THREAT_RULES, AccuracyReceiptError, build_receipt
from megalodon.rule_catalog import THREAT_RULE_IDS

ROOT = Path(__file__).resolve().parents[1]
SLOW = ROOT / "megalodon" / "reference" / "labelled-slow-v1"
CORE = ROOT / "megalodon" / "reference" / "labelled-v1"
COMMIT, TREE = "a" * 40, "b" * 40


def _receipt(**kwargs):
    return build_receipt(source_commit=COMMIT, source_tree=TREE, **kwargs)


def _copy(tmp_path, source=SLOW):
    target = tmp_path / "corpus"
    shutil.copytree(source, target)
    return target


def _rewrite(target, change):
    manifest = json.loads((target / "manifest.json").read_text())
    change(manifest)
    (target / "manifest.json").write_text(json.dumps(manifest))


def _matrix(tp, fp, fn, tn):
    return {"true_positive": tp, "false_positive": fp, "false_negative": fn, "true_negative": tn}


def test_slow_corpus_matches_its_generator():
    result = subprocess.run([sys.executable, "tools/build_slow_corpus.py", "--check"], cwd=ROOT)
    assert result.returncode == 0


def test_slow_receipt_scores_each_labelled_threat_rule():
    receipt = _receipt(bundled="labelled-slow-v1")
    rules = receipt["results"]["rules"]
    assert receipt["corpus"]["corpus_id"] == "synthetic-labelled-slow-v1"
    assert receipt["corpus"]["kind"] == "bundled"
    assert set(rules) == {"SYN_FLOOD", "PORT_SCAN", "DNS_TUNNELING", *THREAT_RULES, *CHECK_RULES}
    assert rules["SEQUENTIAL_SCAN"]["matrix"] == _matrix(3, 0, 1, 2)
    assert rules["SLOW_SCAN"]["matrix"] == _matrix(1, 0, 2, 3)
    assert rules["PORT_SCAN"]["matrix"] == _matrix(0, 0, 3, 3)
    assert rules["DATA_EXFILTRATION"]["matrix"] == _matrix(1, 0, 2, 2)
    assert rules["SLOW_EXFILTRATION"]["matrix"] == _matrix(1, 0, 1, 3)
    assert rules["BEACONING"]["matrix"] == _matrix(1, 0, 3, 1)
    assert rules["BEACON_COMB"]["matrix"] == _matrix(3, 0, 1, 1)
    assert rules["DNS_TUNNEL_CHURN"]["matrix"] == _matrix(1, 0, 1, 2)
    assert rules["DNS_TUNNEL_VOLUME"]["matrix"] == _matrix(1, 0, 1, 2)
    assert rules["LATERAL_NEW_EDGE"]["matrix"] == _matrix(2, 0, 0, 2)
    assert rules["DIRECT_IP_CONNECT"]["matrix"] == _matrix(1, 0, 0, 1)
    # The known limits show up as named misses and false alarms, not as a clean score.
    assert rules["SEQUENTIAL_SCAN"]["cases_misclassified"] == ["scan-target-never-answers"]
    assert rules["SLOW_EXFILTRATION"]["cases_misclassified"] == ["upload-under-allowance-3h"]
    assert rules["BEACONING"]["cases_misclassified"] == [
        "beacon-jitter-25pct", "beacon-jitter-60pct", "beacon-two-hour-sleep"]
    # The scheduled rhythm check covers the jittered and two-hour beacons; heavy jitter stays a named miss.
    assert rules["BEACON_COMB"]["cases_misclassified"] == ["beacon-jitter-60pct"]
    # A busy page of numbered names is no longer churn (Dec 17 2026); the slow tunnel is left to VOLUME.
    assert rules["DNS_TUNNEL_CHURN"]["cases_misclassified"] == ["dns-tunnel-slow-volume"]
    loss = receipt["results"]["loss"]
    assert (loss["rows_read"], loss["rows_replayed"], loss["cases_degraded"]) == (3200, 3200, [])
    for rule in rules.values():
        assert sum(rule["matrix"].values()) + sum(rule["outside_matrix"].values()) == 26


def test_slow_receipt_records_the_threat_settings_it_ran_with():
    receipt = _receipt(bundled="labelled-slow-v1")
    settings = receipt["effective_threat_settings"]
    assert settings["dns_names"] is True and settings["enabled"] is True
    assert settings["lateral_learning_hours"] == 1
    assert settings["slow_exfiltration_allowance_kib"] == 128 and settings["beacon_jitter_percent"] == 10
    assert receipt["network_access_performed"] is False and receipt["action_status"] == "not_attempted"


def test_a_core_only_corpus_gives_the_same_receipt_as_before():
    receipt = _receipt()
    assert set(receipt["results"]["rules"]) == {"SYN_FLOOD", "PORT_SCAN", "DNS_TUNNELING"}
    assert "effective_threat_settings" not in receipt
    assert set(receipt["results"]["cases"][0]["findings"]) == {"SYN_FLOOD", "PORT_SCAN", "DNS_TUNNELING"}


def test_every_labelled_threat_rule_is_a_catalogued_threat_rule():
    assert set(DETECTOR_RULES) <= set(THREAT_RULE_IDS)


def test_the_guide_lists_exactly_the_unscored_threat_rules():
    guide = (Path(__file__).parents[1] / "docs/detector-accuracy-receipts.md").read_text(encoding="utf-8")
    section = guide.split("### Reading the coverage boundary", 1)[1].split("\n### ", 1)[0]
    table = "\n".join(line for line in section.splitlines() if line.startswith("|"))
    unscored = set(THREAT_RULE_IDS) - set(DETECTOR_RULES)
    assert unscored == {"IOC_MATCH", "DECOY_TOUCH"}
    assert sorted(re.findall(r"`([A-Z0-9_]+)`", table)) == sorted(unscored)
    assert f"The other {len(unscored)} are outside" in section
    assert f"has {len(THREAT_RULE_IDS)} threat rules. The receipt accepts labels for " \
        f"{len(DETECTOR_RULES)} of them" in section


@pytest.mark.parametrize("rule", sorted(set(THREAT_RULE_IDS) - set(DETECTOR_RULES)))
def test_a_rule_that_only_matches_the_owners_lists_is_refused_as_a_label(tmp_path, rule):
    target = _copy(tmp_path)
    _rewrite(target, lambda m: m["cases"][0]["labels"].update({rule: "negative"}))
    with pytest.raises(AccuracyReceiptError, match=r"^INVALID_LABELS$"):
        _receipt(corpus=target)


@pytest.mark.parametrize("profile", [
    {"watchlist_path": "/tmp/list"},          # not a number or switch
    {"decoy_ports": [1]},
    {"dns_names": 1},
    {"slow_exfiltration_allowance_kib": True},
    {"slow_exfiltration_allowance_kib": -1},
    {"no_such_setting": 1},
    [],
])
def test_threat_profiles_refuse_other_lists_and_wrong_types(tmp_path, profile):
    target = _copy(tmp_path)
    _rewrite(target, lambda m: m.update({"threat_profile": profile}))
    with pytest.raises(AccuracyReceiptError, match=r"^INVALID_THREAT_PROFILE$"):
        _receipt(corpus=target)


def test_without_dns_name_review_the_dns_rules_can_only_miss(tmp_path):
    target = _copy(tmp_path)
    _rewrite(target, lambda m: m.update({"threat_profile": {}}))
    rules = _receipt(corpus=target)["results"]["rules"]
    assert rules["DNS_TUNNEL_VOLUME"]["matrix"] == _matrix(0, 0, 2, 2)
    assert rules["DNS_TUNNEL_CHURN"]["matrix"] == _matrix(0, 0, 2, 2)
    assert rules["DIRECT_IP_CONNECT"]["matrix"] == _matrix(0, 0, 1, 1)
    # The switched-off rules examined nothing, so no negative counts as relevant traffic.
    for rule, negatives in (("DNS_TUNNEL_CHURN", 2), ("DNS_TUNNEL_VOLUME", 2), ("DIRECT_IP_CONNECT", 1)):
        assert rules[rule]["false_positive_rate_examined"]["denominator"] == 0
        assert rules[rule]["negatives_not_examined"] == negatives


def test_the_core_scan_profile_reaches_the_threat_detector(tmp_path):
    # 40 distinct ports in one second: PORT_SCAN reports it only at its default 20; at 50 it is SLOW_SCAN's.
    rows = [json.dumps({"byte_count": 60, "dst_ip": "192.168.1.10", "dst_port": 1000 + n, "interface": "t",
                        "metadata": {}, "observed_at": f"2020-01-01T00:00:00.{n:02d}0000Z", "protocol": "TCP",
                        "src_ip": "192.168.1.50", "src_port": 40000, "tcp_flags": ["SYN"]},
                       sort_keys=True, separators=(",", ":")) for n in range(40)]
    data = ("\n".join(rows) + "\n").encode()
    target = _copy(tmp_path)
    (target / "burst.jsonl").write_bytes(data)

    def change(manifest):
        manifest["detector_profile"]["port_scan_distinct_ports"] = 50
        manifest["cases"] = [{"id": "burst", "file": "burst.jsonl", "sha256": hashlib.sha256(data).hexdigest(),
                              "records": 40, "labels": {"SLOW_SCAN": "positive", "PORT_SCAN": "positive"}}]

    _rewrite(target, change)
    rules = _receipt(corpus=target)["results"]["rules"]
    assert rules["PORT_SCAN"]["matrix"] == _matrix(0, 0, 1, 0)
    assert rules["SLOW_SCAN"]["matrix"] == _matrix(1, 0, 0, 0)


def test_a_compressed_case_is_checked_against_its_uncompressed_digest(tmp_path):
    target = _copy(tmp_path)
    name = "beacon-steady-60s.jsonl.bz2"
    rows = bz2.decompress((target / name).read_bytes()).replace(b'"dst_port":443', b'"dst_port":444', 1)
    assert b'"dst_port":444' in rows
    (target / name).write_bytes(bz2.compress(rows))
    with pytest.raises(AccuracyReceiptError, match=r"^CASE_DIGEST_MISMATCH$"):
        _receipt(corpus=target)


@pytest.mark.parametrize("damage", [
    lambda packed: packed[:-8],                     # truncated stream
    lambda packed: packed + b"trailing",            # data after the stream
    lambda packed: b"BZh9" + b"\0" * 40,            # not a stream
])
def test_a_damaged_compressed_case_is_unreadable(tmp_path, damage):
    target = _copy(tmp_path)
    name = "beacon-steady-60s.jsonl.bz2"
    (target / name).write_bytes(damage((target / name).read_bytes()))
    with pytest.raises(AccuracyReceiptError, match=r"^CASE_UNREADABLE$"):
        _receipt(corpus=target)


def test_a_compressed_case_may_not_expand_past_the_case_bound(tmp_path, monkeypatch):
    target = _copy(tmp_path)
    data = b'{"x":1}\n' * 2000
    (target / "beacon-steady-60s.jsonl.bz2").write_bytes(bz2.compress(data))
    _rewrite(target, lambda m: next(c for c in m["cases"] if c["id"] == "beacon-steady-60s").update(
        {"sha256": hashlib.sha256(data).hexdigest(), "records": 2000}))
    monkeypatch.setattr("megalodon.accuracy_receipt.MAX_CASE_BYTES", 1024)
    with pytest.raises(AccuracyReceiptError, match=r"^CASE_UNREADABLE$"):
        _receipt(corpus=target)


def test_a_bundled_name_and_a_directory_cannot_both_be_chosen(tmp_path):
    with pytest.raises(AccuracyReceiptError, match=r"^CORPUS_CONFLICT$"):
        _receipt(corpus=_copy(tmp_path), bundled="labelled-slow-v1")
    with pytest.raises(AccuracyReceiptError, match=r"^CORPUS_NOT_FOUND$"):
        _receipt(bundled="labelled-v9")


def test_cli_replays_the_bundled_slow_corpus(capsys):
    assert evaluation.main(["accuracy-receipt", "--source-commit", COMMIT, "--source-tree", TREE,
                            "--bundled", "labelled-slow-v1"]) == 0
    receipt = json.loads(capsys.readouterr().out)
    assert receipt["corpus"]["corpus_id"] == "synthetic-labelled-slow-v1"
    assert receipt["results"]["rules"]["SEQUENTIAL_SCAN"]["matrix"]["true_positive"] == 3


def test_cli_refuses_a_bundled_name_with_a_directory(tmp_path, capsys):
    assert evaluation.main(["accuracy-receipt", "--source-commit", COMMIT, "--source-tree", TREE,
                            "--bundled", "labelled-slow-v1", "--corpus", str(_copy(tmp_path, CORE))]) == 2
    assert "CORPUS_CONFLICT" in capsys.readouterr().out


def test_public_to_public_starts_are_not_examined_by_the_rhythm_check():
    from megalodon.accuracy_receipt import _EXAMINES
    from megalodon.models import PacketEvent
    from datetime import datetime, timezone
    at = datetime(2030, 1, 1, tzinfo=timezone.utc)
    outside = PacketEvent(at, "8.8.4.4", "9.9.9.9", "TCP", src_port=5000, dst_port=443, tcp_flags=frozenset({"SYN"}))
    inside = PacketEvent(at, "192.168.1.50", "9.9.9.9", "TCP", src_port=5000, dst_port=443, tcp_flags=frozenset({"SYN"}))
    assert _EXAMINES["BEACON_COMB"](outside) is False and _EXAMINES["BEACON_COMB"](inside) is True
