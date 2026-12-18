"""Reporting contract only: synthetic receipts, no traffic or detector execution."""
import json
from dataclasses import replace
from hashlib import sha256
from unittest import TestCase
from unittest.mock import patch

from megalodon import threshold_proposal as tp


class HeldOutReportTest(TestCase):
    def setUp(self):
        self.tuning = {"detector_profile": tp.DetectionSettings(), "cases": [{"sha256": "1" * 64}]}
        self.held = {"detector_profile": tp.DetectionSettings(), "cases": [{"sha256": "2" * 64}],
                     "corpus_id": "held"}

    def report(self, counts, refused=0, changed_arm=None):
        rule = "SLOW_SCAN"
        result = {"setting": tp.RULES[rule][1], "current_value": 1, "proposed_value": 2,
                  "window_seconds": 1, "tuning_corpus": {"manifest_sha256": "a" * 64,
                                                    "rows_refused": 0, "negative_cases_excluded": []}}
        receipts = []
        for index, count in enumerate(counts):
            rules = {}
            if count is not None:
                rules[rule] = {
                    "matrix": {"true_positive": 0, "true_negative": count, "false_positive": 0, "false_negative": int(bool(count))},
                    "outside_matrix": {"unlabelled_quiet": int(count == 0)},
                    "cases_misclassified": ["held-out-case-name"],
                }
            loss = {"rows_read": 3 + refused, "rows_replayed": 3, "rows_refused_by_admission": refused,
                    "rows_refused_by_detector": 0, "cases_degraded": []}
            digest = sha256(b"changed" if changed_arm == index else b"held").hexdigest()
            receipts.append({"corpus": {"manifest_sha256": digest},
                             "results": {"rules": rules, "loss": loss}, "results_sha256": "b" * 64})
        manifest = (None, None, b"held", self.held)
        with (
            patch.object(tp, "_corpus", return_value=manifest),
            patch.object(tp.ar, "build_receipt", side_effect=receipts),
        ):
            return tp._held_out(rule, result, "held", None, "c" * 40, "d" * 40, tuning=self.tuning)

    def test_missing_rule_is_not_a_comparison(self):
        report = self.report([None, None])
        self.assertEqual(report["status"], "insufficient_evidence")
        self.assertEqual(report["current"]["status"], "rule_not_scored_on_held_out_corpus")
        self.assertNotIn("matrix", report["proposed"])

    def test_empty_matrix_preserves_exclusions(self):
        report = self.report([0, 0], refused=1)
        self.assertEqual(report["status"], "insufficient_evidence")
        self.assertEqual(report["current"]["outside_matrix"]["unlabelled_quiet"], 1)
        self.assertEqual(report["proposed"]["coverage"]["rows_refused_by_admission"], 1)

    def test_both_arms_need_scores(self):
        for counts in ([1, None], [0, 1]):
            with self.subTest(counts=counts):
                self.assertEqual(self.report(counts)["status"], "insufficient_evidence")

    def test_scored_replay_keeps_existing_status(self):
        self.assertEqual(self.report([1, 1])["status"], "replayed")
        self.assertEqual(self.report([1, 1], refused=1)["status"], "replayed_with_exclusions")

    def test_shared_case_under_another_name_is_refused(self):
        self.held["cases"].append({"sha256": "1" * 64, "id": "renamed"})
        with self.assertRaisesRegex(tp.ThresholdProposalError, "HELD_OUT_CASE_OVERLAP"):
            self.report([])

    def test_shared_source_even_with_disjoint_cases(self):
        self.tuning["source"] = self.held["source"] = {"archive_sha256": "f" * 64}
        with self.assertRaisesRegex(tp.ThresholdProposalError, "HELD_OUT_SHARED_ARCHIVE"):
            self.report([])

    def test_core_drift_is_refused(self):
        profile = self.held["detector_profile"]
        self.held["detector_profile"] = replace(profile, max_tracked_sources=profile.max_tracked_sources - 1)
        with self.assertRaisesRegex(tp.ThresholdProposalError, "HELD_OUT_PROFILE_MISMATCH"):
            self.report([])

    def test_threat_drift_is_refused(self):
        profile = tp.ThreatDetectionSettings()
        self.held["threat_profile"] = replace(profile, enabled=not profile.enabled)
        with self.assertRaisesRegex(tp.ThresholdProposalError, "HELD_OUT_PROFILE_MISMATCH"):
            self.report([])

    def test_overridden_fields_can_differ(self):
        profile = tp.ThreatDetectionSettings()
        self.held["threat_profile"] = replace(profile, slow_scan_window_seconds=profile.slow_scan_window_seconds + 1)
        self.assertEqual(self.report([1, 1])["status"], "replayed")

    def test_manifest_change_on_either_arm_is_refused(self):
        for index in (0, 1):
            with self.subTest(index=index), self.assertRaisesRegex(tp.ThresholdProposalError, "HELD_OUT_MANIFEST_CHANGED"):
                self.report([1, 1], changed_arm=index)

    def record(self):
        for i, dataset in enumerate((self.tuning, self.held)):
            dataset["source"] = {"archive_sha256": str(i + 3) * 64}
            dataset["capture_loss"] = {"status": "declared", "dropped_packets": 0}
        return self.report([1, 1])["research_record"]

    def test_review_only_and_deduplication(self):
        from tools.abyss import ledger
        rec = self.record()
        result = ledger(json.dumps([rec, rec]))
        self.assertEqual(result["duplicates"], 1)
        self.assertEqual(len(result["registry"]), 1)
        self.assertEqual(result["registry"][0]["decision"], "REVIEW")
        self.assertEqual(result["authority"], "ADVISORY_ONLY")
        self.assertEqual(result["release"], "HOLD")
        self.assertNotIn("held-out-case-name", json.dumps(rec))
        self.assertNotIn("settings_overrides", json.dumps(rec))

    def test_unknown_is_not_zero(self):
        from tools.abyss import ledger
        rec = self.report([1, 1])["research_record"]
        row = ledger(json.dumps([rec]))["registry"][0]
        self.assertEqual(row["decision"], "ABSTAIN")
        self.assertIn("archive_identity_missing", row["reasons"])
        self.assertIn("held_loss_unknown", row["reasons"])

    def test_gaps_and_order(self):
        from tools.abyss import ledger
        self.record()
        records = [self.report(c, r)["research_record"] for c, r in
                   [([None, None], 0), ([1, 1], 1), ([1, 2], 0), ([0, 0], 0)]]
        records.extend([dict(self.record(), tuning_loss=1), dict(self.record(), tuning_refused=1)])
        result = ledger(json.dumps(records))
        self.assertEqual(result, ledger(json.dumps(records[::-1], sort_keys=True)))
        self.assertTrue(all(row["decision"] == "ABSTAIN" for row in result["registry"]))

    def test_unapproved_fields_and_bad_types(self):
        from tools.abyss import ledger
        rec = self.record()
        for bad in (dict(rec, path="private"), dict(rec, tuning_loss=False),
                    dict(rec, held=rec["tuning"]), dict(rec, proposed=dict(rec["proposed"], name="private"))):
            with self.assertRaises(ValueError):
                ledger(json.dumps([bad]))
