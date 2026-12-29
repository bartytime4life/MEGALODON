"""Validate the historical review handoff, not an operational authority gate."""

from hashlib import sha256
import json
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]


class Stage0EvidenceRegisterTests(unittest.TestCase):
    def setUp(self):
        self.register = json.loads((ROOT / "docs/plans/stage0-evidence-20261228.json").read_bytes())

    def test_historical_packet_and_expected_only_scope(self):
        value = self.register
        airlock = value["airlock"]
        self.assertEqual(airlock["packet_path"], "docs/plans/qwen-airlock-20261222.json")
        raw = (ROOT / airlock["packet_path"]).read_bytes()
        self.assertEqual(sha256(raw).hexdigest(), airlock["packet_sha256"])
        packet = json.loads(raw)
        self.assertEqual(airlock["packet_basis"], packet["basis_commit"])
        for key in ("scope", "reason", "corpus_id", "case_count", "expected_only", "evidence"):
            self.assertEqual(airlock[key], packet[key])
        self.assertEqual(airlock["scope"], "synthetic_fixture")
        self.assertIsNone(airlock["observed_model_outcomes"])
        self.assertEqual(sum(airlock["expected_only"].values()), airlock["case_count"])
        self.assertEqual(len(airlock["evidence"]), 7)
        self.assertTrue(all(item is None for item in airlock["evidence"].values()))
        self.assertEqual(set(airlock["requirements"]), set(airlock["evidence"]))
        for key, requirement in airlock["requirements"].items():
            self.assertTrue(requirement["required_artifact"])
            self.assertTrue(requirement["reviewer_role"])
            self.assertEqual(requirement["status"], "NOT_RUN" if key == "model_execution_evidence" else "NOT_RECORDED")
            for field in ("recorded_artifact", "exact_runtime_identity", "reviewer_identity"):
                self.assertIsNone(requirement[field])

    def test_held_authority_and_scoped_evidence(self):
        value = self.register
        self.assertEqual((value["state"], value["decision"], value["binding"]), ("HOLD", "DENY", "UNBOUND"))
        self.assertEqual(value["denial_code"], "STAGE0_OFFLINE_EFFECT_DENIED")
        self.assertEqual(value["native_lanes"], dict.fromkeys(("qwen", "tshark", "zeek", "suricata"), "NOT_RUN"))
        flags = ("egress", "background_model", "model_execution", "host_control",
                 "installation", "release", "deployment", "detector", "response",
                 "operator_acceptance", "merge")
        self.assertEqual(set(value["authority"]), set(flags))
        self.assertTrue(all(flag is False for flag in value["authority"].values()))
        criteria = ("immutable_selection", "support_denial_matrix", "qwen_zero_effect",
                    "completed_file_readers", "source_package_parity", "independent_review",
                    "owner_disposition", "separate_authorities")
        self.assertEqual([row["id"] for row in value["criteria"]], list(criteria))
        self.assertTrue(all(row["status"] == "OPEN" and row["gap"] for row in value["criteria"]))
        self.assertEqual(set(value["analyzer_lanes"]), {"tshark", "zeek", "suricata"})
        self.assertTrue(all(lane["native"] == "NOT_RUN" for lane in value["analyzer_lanes"].values()))
        scope = value["scoped_evidence"]
        self.assertIsNone(scope["tripwire_counts"])
        self.assertEqual(scope["individual_receipt_parity"], "NOT_RUN")
        self.assertEqual(scope["parity"], "scoped_source_installed_equivalence")
        self.assertIn("native_code_and_whole_process_effects", scope["exclude"])
