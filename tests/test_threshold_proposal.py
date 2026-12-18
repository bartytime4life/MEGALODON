"""Threshold proposals from the tail of normal traffic: propose on one corpus, replay on another, adopt nothing."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import random

import pytest

from megalodon import accuracy_receipt as ar
from megalodon import threshold_proposal as tp
from megalodon.evaluation import main as evaluate

COMMIT, TREE = "a" * 40, "b" * 40
START = datetime(2030, 1, 1, tzinfo=timezone.utc)
PROFILE = dict(alert_cooldown_seconds=30, dns_query_length=50, max_events_per_source_window=4096,
               max_tracked_sources=4096, port_scan_distinct_ports=20, port_scan_window_seconds=5,
               syn_flood_threshold=100, syn_flood_window_seconds=10)


def _row(moment, src, port):
    return json.dumps(dict(byte_count=60, dst_ip="198.51.100.80", dst_port=port, interface="t", metadata={},
                           observed_at=moment.isoformat().replace("+00:00", "Z"), protocol="TCP", src_ip=src,
                           src_port=40000, tcp_flags=["SYN"]), sort_keys=True)


def _normal(seed, blocks):
    """Each 5-second block, one client touches 1 + a geometric number of ports: a light, known tail."""
    rng = random.Random(seed)
    rows = []
    for block in range(blocks):
        moment = START + timedelta(seconds=10 * block)
        count = 1 + min(int(rng.expovariate(0.6)), 15)
        rows += [_row(moment + timedelta(milliseconds=10 * i), f"203.0.113.{1 + block % 50}", 1000 + i)
                 for i in range(count)]
    return rows


def _scan(ports):
    return [_row(START + timedelta(days=2, milliseconds=20 * i), "203.0.113.200", 2000 + i) for i in range(ports)]


def _corpus(folder, cases, corpus_id):
    folder.mkdir()
    entries = []
    for name, rows, label in cases:
        data = ("\n".join(rows) + "\n").encode()
        (folder / f"{name}.jsonl").write_bytes(data)
        entries.append(dict(id=name, file=f"{name}.jsonl", sha256=hashlib.sha256(data).hexdigest(),
                            records=len(rows), labels={"PORT_SCAN": label}))
    manifest = dict(schema=ar.CORPUS_SCHEMA, corpus_id=corpus_id, origin="synthetic", population="test traffic.",
                    labelling_rules=["positive: a scan."], labeller="test", detector_profile=PROFILE,
                    detector_clock="2030-02-01T00:00:00Z", capture_loss={"status": "not_recorded"}, cases=entries)
    (folder / "manifest.json").write_text(json.dumps(manifest))
    return str(folder)


@pytest.fixture
def corpora(tmp_path):
    tuning = _corpus(tmp_path / "tuning", [("normal-a", _normal(1, 1500), "negative"),
                                           ("normal-b", _normal(2, 1500), "negative"),
                                           ("scan", _scan(40), "positive")], "tuning")
    held = _corpus(tmp_path / "held", [("normal-c", _normal(3, 1500), "negative"),
                                       ("scan", _scan(30), "positive")], "held-out")
    return tuning, held


def test_the_fit_recovers_a_known_tail():
    rng = random.Random(7)
    # Exponential: shape 0. Generalized Pareto with shape 0.25, scale 0.5, by inversion.
    exponential = tp.fit_tail([rng.expovariate(1 / 3) for _ in range(20000)], 0.0)
    assert abs(exponential["shape"]) < 0.05 and abs(exponential["scale"] - 3) < 0.15
    pareto = tp.fit_tail([(rng.random() ** -0.25 - 1) * 2 for _ in range(20000)], 0.0)
    assert abs(pareto["shape"] - 0.25) < 0.05 and abs(pareto["scale"] - 0.5) < 0.05


def test_too_few_points_above_the_level_give_no_tail_and_no_proposal():
    fit = tp.fit_tail([1] * 50 + [5] * 3)
    assert fit["method"] == "insufficient_tail" and fit["largest"] == 5
    assert tp.return_level(fit, 0.001, sorted([1] * 50 + [5] * 3)) is None
    assert tp.fit_tail([])["method"] == "no_samples"


def test_the_return_level_inside_the_body_is_read_from_the_data():
    ordered = sorted(range(1, 1001))
    fit = tp.fit_tail(ordered)
    # A 20% exceedance chance lies inside the body: the empirical 80th percentile.
    assert tp.return_level(fit, 0.2, ordered) == 800.0
    # Far out, the fitted tail goes past the largest value seen.
    assert tp.return_level(fit, 1e-6, ordered) > 1000 or fit["shape"] < 0


def test_a_proposal_from_normal_traffic_names_its_corpus_and_changes_nothing(corpora):
    tuning, _held = corpora
    before = tp.RULES["PORT_SCAN"]
    result = tp.propose("PORT_SCAN", corpus=tuning, days_per_alert=30)
    assert result["status"] == "proposal_only" and result["settings_changed"] is False
    assert result["tail"]["method"] == "generalized_pareto_pwm"
    assert result["tuning_corpus"]["negative_cases"] == 2
    assert result["tuning_corpus"]["manifest_sha256"] == hashlib.sha256(
        (Path(tuning) / "manifest.json").read_bytes()).hexdigest()
    # Normal clients touch at most 16 ports in a block, so the proposal lies above what they do and the
    # proposal never needs more than the largest count seen plus a fitted margin.
    largest = result["tail"]["largest"]
    assert largest <= 16
    assert largest < result["proposed_value"] <= 64
    # Ties among small whole counts give a bounded fit whose end point falls short of the data: floored.
    assert result["floored_at_largest_seen"] is True and result["proposed_value"] == largest + 1
    assert result["direction"] in ("raise", "lower", "keep") and result["current_value"] == 20
    # A stricter target (one alert in ten years) never proposes a lower value.
    stricter = tp.propose("PORT_SCAN", corpus=tuning, days_per_alert=3650)
    assert stricter["proposed_value"] >= result["proposed_value"]
    assert tp.RULES["PORT_SCAN"] == before


def test_the_held_out_corpus_replays_both_values_through_the_detector(corpora):
    tuning, held = corpora
    result = tp.propose("PORT_SCAN", corpus=tuning, held_out=held, source_commit=COMMIT, source_tree=TREE)
    replay = result["held_out"]
    assert replay["status"] == "replayed" and replay["corpus_id"] == "held-out"
    assert replay["current"]["value"] == 20 and replay["proposed"]["value"] == result["proposed_value"]
    for name in ("current", "proposed"):
        matrix = replay[name]["matrix"]
        assert matrix["true_negative"] + matrix["false_positive"] == 1
        assert matrix["true_positive"] + matrix["false_negative"] == 1
    # The held-out 30-port scan is caught at the current 20 and missed only if the proposal rose past 30.
    assert replay["current"]["matrix"]["true_positive"] == 1
    assert replay["proposed"]["matrix"]["true_positive"] == (1 if result["proposed_value"] <= 30 else 0)


def test_the_tuning_corpus_cannot_be_its_own_held_out_corpus(corpora):
    tuning, _held = corpora
    with pytest.raises(tp.ThresholdProposalError, match="HELD_OUT_IS_TUNING_CORPUS"):
        tp.propose("PORT_SCAN", corpus=tuning, held_out=tuning, source_commit=COMMIT, source_tree=TREE)
    with pytest.raises(tp.ThresholdProposalError, match="SOURCE_IDENTITY_REQUIRED"):
        tp.propose("PORT_SCAN", corpus=tuning, held_out=corpora[1])


def test_unsupported_rules_and_targets_are_refused(corpora):
    with pytest.raises(tp.ThresholdProposalError, match="RULE_NOT_SUPPORTED"):
        tp.propose("BEACONING", corpus=corpora[0])
    with pytest.raises(tp.ThresholdProposalError, match="INVALID_TARGET"):
        tp.propose("PORT_SCAN", corpus=corpora[0], days_per_alert=0)


def test_the_bundled_corpora_are_too_small_to_propose_anything():
    # The bundled synthetic corpora probe edges with a handful of cases: no tail to fit, and the report says so.
    for corpus in ar.BUNDLED_CORPORA:
        for rule in tp.SUPPORTED:
            result = tp.propose(rule, bundled=corpus)
            assert result["proposed_value"] is None and "No proposal" in result["note"]


def test_a_receipt_with_overrides_names_them_and_one_without_is_unchanged(corpora):
    tuning, _held = corpora
    plain = ar.build_receipt(source_commit=COMMIT, source_tree=TREE, corpus=tuning, now=START)
    assert "settings_overrides" not in plain
    changed = ar.build_receipt(source_commit=COMMIT, source_tree=TREE, corpus=tuning, now=START,
                               settings_overrides={"port_scan_distinct_ports": 50})
    assert changed["settings_overrides"] == {"port_scan_distinct_ports": 50}
    assert changed["effective_settings"]["port_scan_distinct_ports"] == 50
    assert changed["results"]["rules"]["PORT_SCAN"]["matrix"]["false_negative"] == 1
    for bad in ({"no_such_setting": 3}, {"port_scan_distinct_ports": -1}, {"slow_scan_distinct_ports": True}):
        with pytest.raises(ar.AccuracyReceiptError, match="INVALID_SETTINGS_OVERRIDE"):
            ar.build_receipt(source_commit=COMMIT, source_tree=TREE, corpus=tuning, settings_overrides=bad)


def test_the_command_prints_a_proposal_and_refuses_bad_input(corpora, capsys):
    assert evaluate(["threshold-propose", "--rule", "PORT_SCAN", "--corpus", corpora[0]]) == 0
    printed = json.loads(capsys.readouterr().out)
    assert printed["schema"] == tp.SCHEMA and isinstance(printed["proposed_value"], int)
    assert evaluate(["threshold-propose", "--rule", "PORT_SCAN", "--corpus", corpora[0],
                     "--held-out", corpora[0], "--source-commit", COMMIT, "--source-tree", TREE]) == 2
    assert json.loads(capsys.readouterr().out)["error"] == "HELD_OUT_IS_TUNING_CORPUS"
