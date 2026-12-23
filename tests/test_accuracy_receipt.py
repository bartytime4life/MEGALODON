import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys

import pytest

from megalodon import evaluation
from megalodon.accuracy_receipt import (
    AccuracyReceiptError,
    build_receipt,
    parse_manifest,
    write_receipt,
)

ROOT = Path(__file__).resolve().parents[1]
BUNDLED = ROOT / "megalodon" / "reference" / "labelled-v1"
COMMIT, TREE = "a" * 40, "b" * 40


def _receipt(**kwargs):
    return build_receipt(source_commit=COMMIT, source_tree=TREE, **kwargs)


def _copy(tmp_path):
    target = tmp_path / "corpus"
    shutil.copytree(BUNDLED, target)
    return target


def _rewrite(target, change):
    manifest = json.loads((target / "manifest.json").read_text())
    change(manifest)
    (target / "manifest.json").write_text(json.dumps(manifest))


def test_bundled_corpus_matches_its_generator():
    result = subprocess.run([sys.executable, "tools/build_labelled_corpus.py", "--check"], cwd=ROOT)
    assert result.returncode == 0


def test_bundled_receipt_counts_each_rule_with_explicit_denominators():
    receipt = _receipt()
    rules = receipt["results"]["rules"]
    assert rules["SYN_FLOOD"]["matrix"] == {
        "true_positive": 1, "false_positive": 1, "false_negative": 2, "true_negative": 13}
    assert rules["PORT_SCAN"]["matrix"] == {
        "true_positive": 3, "false_positive": 1, "false_negative": 2, "true_negative": 11}
    assert rules["DNS_TUNNELING"]["matrix"] == {
        "true_positive": 1, "false_positive": 1, "false_negative": 1, "true_negative": 14}
    assert rules["SYN_FLOOD"]["recall"] == {
        "numerator": 1, "denominator": 3, "value": 0.333333, "wilson95": [0.061492, 0.79234]}
    assert rules["PORT_SCAN"]["precision"] == {
        "numerator": 3, "denominator": 4, "value": 0.75, "wilson95": [0.300642, 0.954413]}
    assert rules["SYN_FLOOD"]["cases_misclassified"] == [
        "service-repeat-one-port", "syn-flood-distributed", "syn-flood-slow"]


def test_indeterminate_and_unlabelled_cases_stay_outside_the_matrix():
    rules = _receipt()["results"]["rules"]
    assert rules["SYN_FLOOD"]["outside_matrix"]["indeterminate_fired"] == 1
    assert rules["DNS_TUNNELING"]["outside_matrix"]["indeterminate_fired"] == 1
    assert rules["PORT_SCAN"]["outside_matrix"]["unlabelled_quiet"] == 1
    for rule in rules.values():
        assert sum(rule["matrix"].values()) + sum(rule["outside_matrix"].values()) == 18


def test_refused_rows_are_reported_beside_the_counts_not_inside_them():
    receipt = _receipt()
    loss = receipt["results"]["loss"]
    assert (loss["rows_read"], loss["rows_replayed"], loss["rows_refused_by_admission"]) == (1702, 1699, 3)
    assert loss["cases_with_refused_rows"] == ["scan-with-damaged-rows"]
    assert loss["declared_capture_loss"] == {"status": "not_recorded"}
    damaged = next(case for case in receipt["results"]["cases"] if case["id"] == "scan-with-damaged-rows")
    assert [item["line"] for item in damaged["first_refusals"]] == [11, 12, 13]
    assert damaged["findings"]["PORT_SCAN"] > 0


def test_receipt_states_its_scope_and_takes_no_action():
    receipt = _receipt()
    assert receipt["corpus"]["origin"] == "synthetic"
    assert receipt["corpus"]["kind"] == "bundled"
    assert receipt["corpus"]["manifest_sha256"] == hashlib.sha256((BUNDLED / "manifest.json").read_bytes()).hexdigest()
    assert receipt["scope"].startswith("Counts describe only this corpus:")
    assert receipt["source_identity"]["status"] == "caller_declared_unverified"
    assert (receipt["network_access_performed"], receipt["persistence_status"], receipt["action_status"]) == (
        False, "not_attempted", "not_attempted")


def test_results_digest_is_stable_across_runs():
    assert _receipt()["results_sha256"] == _receipt()["results_sha256"]


def test_a_rerun_writes_a_new_private_receipt_and_never_replaces_one(tmp_path):
    first = write_receipt(_receipt(), tmp_path)
    before = first.read_bytes()
    second = write_receipt(_receipt(), tmp_path)
    assert first != second
    assert first.read_bytes() == before
    if sys.platform == "win32":
        # Windows mode bits do not describe access grants. Review the files
        # themselves using the same policy as the Windows core evidence.
        from tools.windows_owned_receipt import access_review

        checks = access_review({"first": first, "second": second})
        assert [check["status"] for check in checks] == ["passed", "passed"], checks
    else:
        assert stat.S_IMODE(os.stat(second).st_mode) == 0o600
    assert json.loads(second.read_text())["schema"] == "detector-accuracy-receipt-v1"


def test_an_existing_name_is_refused(tmp_path, monkeypatch):
    monkeypatch.setattr("megalodon.accuracy_receipt.secrets.token_hex", lambda _n: "00000000")
    receipt = _receipt()
    write_receipt(receipt, tmp_path)
    with pytest.raises(AccuracyReceiptError, match="RECEIPT_EXISTS"):
        write_receipt(receipt, tmp_path)


def test_a_changed_case_file_is_refused(tmp_path):
    corpus = _copy(tmp_path)
    with (corpus / "dns-single-long.jsonl").open("ab") as handle:
        handle.write(b"\n")
    with pytest.raises(AccuracyReceiptError, match="CASE_DIGEST_MISMATCH"):
        _receipt(corpus=corpus)


def test_owner_data_keeps_its_origin_and_declared_capture_loss(tmp_path):
    corpus = _copy(tmp_path)

    def change(manifest):
        manifest["origin"] = "owner_authorized_real"
        manifest["corpus_id"] = "owner-lab-2026-12"
        manifest["capture_loss"] = {"status": "declared", "dropped_packets": 412, "basis": "kernel drop counter"}
    _rewrite(corpus, change)
    receipt = _receipt(corpus=corpus)
    assert receipt["corpus"]["origin"] == "owner_authorized_real"
    assert receipt["corpus"]["kind"] == "operator_supplied"
    assert receipt["results"]["loss"]["declared_capture_loss"]["dropped_packets"] == 412
    assert receipt["results"]["rules"]["PORT_SCAN"]["matrix"]["true_positive"] == 3


SOURCE = {"name": "Example public set", "url": "https://example.org/dataset", "license": "CC BY 4.0",
          "citation": "Author, Example public set, 2026.", "archive_sha256": "c" * 64,
          "labels_basis": "The dataset's published attack schedule, by time window."}


def test_public_data_names_its_source_in_the_receipt(tmp_path):
    corpus = _copy(tmp_path)
    _rewrite(corpus, lambda m: m.update(origin="public_labelled", source=dict(SOURCE)))
    receipt = _receipt(corpus=corpus)
    assert receipt["corpus"]["origin"] == "public_labelled"
    assert receipt["corpus"]["source"] == SOURCE
    assert "not from the owner's network" in receipt["scope"]
    assert "source" not in _receipt()["corpus"]


@pytest.mark.parametrize("change, code", [
    (lambda m: m.update(origin="public_labelled"), "SOURCE_REQUIRED"),
    (lambda m: m.update(source=dict(SOURCE)), "SOURCE_NOT_ALLOWED"),
    (lambda m: m.update(origin="public_labelled", source={**SOURCE, "url": "http://example.org/x"}), "INVALID_SOURCE"),
    (lambda m: m.update(origin="public_labelled", source={**SOURCE, "archive_sha256": "x"}), "INVALID_SOURCE"),
    (lambda m: m.update(origin="public_labelled", source={**SOURCE, "license": ""}), "INVALID_SOURCE"),
    (lambda m: m.update(origin="public_labelled", source={k: v for k, v in SOURCE.items() if k != "citation"}),
     "INVALID_SOURCE"),
    (lambda m: m.update(origin="public_labelled", source={**SOURCE, "extra": "x"}), "INVALID_SOURCE"),
])
def test_public_source_rules(tmp_path, change, code):
    corpus = _copy(tmp_path)
    _rewrite(corpus, change)
    with pytest.raises(AccuracyReceiptError, match=code):
        _receipt(corpus=corpus)


@pytest.mark.parametrize("change, code", [
    (lambda m: m.update(origin="mixed"), "INVALID_ORIGIN"),
    (lambda m: m["cases"][0]["labels"].update(SYN_FLOOD="likely"), "INVALID_LABELS"),
    (lambda m: m["cases"][0]["labels"].update(NEW_RULE="positive"), "INVALID_LABELS"),
    (lambda m: m["cases"][1].update(file="../manifest.json"), "INVALID_CASE_FILE"),
    (lambda m: m["cases"][1].update(id=m["cases"][0]["id"]), "INVALID_CASE_ID"),
    (lambda m: m.update(population=""), "INVALID_POPULATION"),
    (lambda m: m.update(capture_loss={"status": "declared", "dropped_packets": -1, "basis": "x"}),
     "INVALID_CAPTURE_LOSS"),
    (lambda m: m["cases"][0].update(records=1), "CASE_RECORD_COUNT_MISMATCH"),
])
def test_malformed_manifests_are_refused(tmp_path, change, code):
    corpus = _copy(tmp_path)
    _rewrite(corpus, change)
    with pytest.raises(AccuracyReceiptError, match=code):
        _receipt(corpus=corpus)


def test_duplicate_manifest_keys_are_refused():
    with pytest.raises(AccuracyReceiptError, match="DUPLICATE_FIELD"):
        parse_manifest(b'{"schema": "megalodon-labelled-corpus-v1", "schema": "x"}')


def test_a_ratio_with_no_denominator_is_undefined(tmp_path):
    corpus = _copy(tmp_path)

    def change(manifest):
        for case in manifest["cases"]:
            case["labels"]["DNS_TUNNELING"] = "negative"
    _rewrite(corpus, change)
    rule = _receipt(corpus=corpus)["results"]["rules"]["DNS_TUNNELING"]
    assert rule["recall"] == {"numerator": 0, "denominator": 0, "value": "undefined", "wilson95": None}


def test_cli_prints_and_writes_a_receipt(tmp_path, capsys):
    code = evaluation.main(["accuracy-receipt", "--source-commit", COMMIT, "--source-tree", TREE,
                            "--out", str(tmp_path)])
    printed = json.loads(capsys.readouterr().out)
    assert code == 0
    assert Path(printed["written_to"]).parent == tmp_path
    assert len(list(tmp_path.iterdir())) == 1


def test_cli_refuses_an_undeclared_source_identity(capsys):
    code = evaluation.main(["accuracy-receipt", "--source-commit", "HEAD", "--source-tree", TREE])
    assert code == 2
    assert json.loads(capsys.readouterr().out)["error"] == "INVALID_SOURCE_IDENTITY"


def test_a_row_missing_an_address_is_refused_not_fatal(tmp_path):
    corpus = _copy(tmp_path)
    row = b'{"observed_at":"2020-01-01T00:00:00Z","dst_ip":"192.0.2.1"}\n'
    path = corpus / "dns-single-long.jsonl"
    data = row + path.read_bytes()
    path.write_bytes(data)

    def change(manifest):
        case = next(item for item in manifest["cases"] if item["id"] == "dns-single-long")
        case["sha256"] = hashlib.sha256(data).hexdigest()
        case["records"] += 1
    _rewrite(corpus, change)
    receipt = _receipt(corpus=corpus)
    assert receipt["results"]["loss"]["rows_refused_by_admission"] == 4
    case = next(item for item in receipt["results"]["cases"] if item["id"] == "dns-single-long")
    assert case["first_refusals"] == [{"line": 1, "stage": "admission"}]


def test_wilson_intervals_match_an_independent_calculation():
    from megalodon.accuracy_receipt import _wilson95

    # Reference values from the Wilson score formula with z = 1.959964.
    assert _wilson95(1, 2) == [0.094531, 0.905469]
    assert _wilson95(1, 14) == [0.012722, 0.314687]
    assert _wilson95(0, 5) == [0.0, 0.434482]
    assert _wilson95(5, 5) == [0.565518, 1.0]


def _replace_case(corpus, case_id, data):
    (corpus / f"{case_id}.jsonl").write_bytes(data)

    def change(manifest):
        case = next(item for item in manifest["cases"] if item["id"] == case_id)
        case["sha256"] = hashlib.sha256(data).hexdigest()
        case["records"] = data.count(b"\n")
    _rewrite(corpus, change)


def test_a_case_with_no_replayed_row_is_degraded_not_a_miss(tmp_path):
    corpus = _copy(tmp_path)
    rows = (corpus / "scan-fast-tcp.jsonl").read_bytes().splitlines()
    _replace_case(corpus, "scan-fast-tcp",
                  b"".join(row.replace(b'"src_ip"', b'"src_xx"') + b"\n" for row in rows))
    receipt = _receipt(corpus=corpus)
    rule = receipt["results"]["rules"]["PORT_SCAN"]
    # The scan's rows never reached the detector: it leaves the matrix instead of
    # becoming a false negative.
    assert rule["matrix"] == {
        "true_positive": 2, "false_positive": 1, "false_negative": 2, "true_negative": 11}
    assert rule["outside_matrix"]["degraded"] == 1
    assert "scan-fast-tcp" not in rule["cases_misclassified"]
    assert receipt["results"]["loss"]["cases_degraded"] == ["scan-fast-tcp"]
    for data in receipt["results"]["rules"].values():
        assert sum(data["matrix"].values()) + sum(data["outside_matrix"].values()) == 18


def test_a_partly_refused_case_is_still_scored(tmp_path):
    rules = _receipt()["results"]["rules"]
    assert all(rule["outside_matrix"]["degraded"] == 0 for rule in rules.values())
    assert "scan-with-damaged-rows" not in rules["PORT_SCAN"]["cases_misclassified"]


def test_two_cases_with_the_same_bytes_are_refused(tmp_path):
    corpus = _copy(tmp_path)
    _replace_case(corpus, "scan-slow", (corpus / "scan-distributed.jsonl").read_bytes())
    with pytest.raises(AccuracyReceiptError, match="DUPLICATE_CASE_CONTENT"):
        _receipt(corpus=corpus)


def test_false_positive_rate_over_relevant_traffic_leaves_out_unexaminable_negatives():
    rules = _receipt()["results"]["rules"]
    # DNS_TUNNELING has 15 negatives, but only 3 hold a DNS query it examines.
    assert rules["DNS_TUNNELING"]["false_positive_rate_examined"]["denominator"] == 3
    assert rules["DNS_TUNNELING"]["negatives_not_examined"] == 12
    assert rules["SYN_FLOOD"]["false_positive_rate_examined"]["denominator"] == 9
    assert rules["PORT_SCAN"]["false_positive_rate_examined"]["denominator"] == 7


def test_a_rule_fires_only_on_cases_holding_rows_it_examines():
    for case in _receipt()["results"]["cases"]:
        for rule, count in case["findings"].items():
            if count:
                assert case["rows_examined"][rule] > 0, (case["id"], rule)


def test_baselines_compare_each_rule_with_evidence_free_detectors():
    from megalodon.accuracy_receipt import _baseline, _fisher_greater, _ratio

    def scored(tp, fp, fn, tn):
        return {"matrix": {"true_positive": tp, "false_positive": fp, "false_negative": fn, "true_negative": tn},
                "precision": _ratio(tp, tp + fp), "recall": _ratio(tp, tp + fn),
                "false_positive_rate": _ratio(fp, fp + tn)}

    perfect = _baseline("R", scored(10, 0, 0, 10))
    assert perfect["fisher_one_sided_p"] == perfect["best_possible_p"] < 0.05
    assert perfect["verdict"].startswith("better than chance") and perfect["rule"]["youden_j"] == 1.0
    assert perfect["always_alert"] == {"precision": 0.5, "recall": 1.0, "false_positive_rate": 1.0}
    # A rule that alerts on every case is always-alert, whatever its recall.
    assert "always alerting" in _baseline("R", scored(10, 10, 0, 0))["verdict"]
    assert "never alerting" in _baseline("R", scored(0, 0, 10, 10))["verdict"]
    # Random-looking: half the positives and half the negatives.
    coin = _baseline("R", scored(5, 5, 5, 5))
    assert coin["rule"]["youden_j"] == 0.0 and coin["verdict"].startswith("not shown")
    small = _baseline("R", scored(3, 0, 0, 3))
    assert small["best_possible_p"] == 0.05 and small["verdict"].startswith("cannot be shown")
    assert _baseline("R", scored(3, 0, 1, 0))["verdict"].startswith("undefined")
    # Hypergeometric tail by hand: 2x2 table [[3,1],[1,3]] -> P(X>=3) = (16 + 1) / 70.
    assert _fisher_greater(3, 1, 1, 3) == round(17 / 70, 6)


def test_the_bundled_receipt_carries_baselines_outside_its_results_digest():
    receipt = build_receipt(source_commit="a" * 40, source_tree="b" * 40)
    assert set(receipt["baselines"]["rules"]) == set(receipt["results"]["rules"])
    assert "baselines" not in receipt["results"]
    for verdict in receipt["baselines"]["rules"].values():
        assert not verdict["verdict"].startswith("better than chance"), "17 cases cannot show it yet"
