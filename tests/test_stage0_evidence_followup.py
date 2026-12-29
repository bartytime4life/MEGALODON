"""Historical evidence consistency checks; no runtime admission or online lookup."""

from hashlib import sha256
import json
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]


class Stage0EvidenceFollowupTests(unittest.TestCase):
    def setUp(self):
        self.value = json.loads((ROOT / "docs/plans/stage0-evidence-20261229.json").read_bytes())

    def test_prior_snapshot_and_airlock_are_preserved(self):
        prior = self.value["previous_register"]
        self.assertEqual(prior["path"], "docs/plans/stage0-evidence-20261228.json")
        raw = (ROOT / prior["path"]).read_bytes()
        self.assertEqual(sha256(raw).hexdigest(), prior["sha256"])
        historical = json.loads(raw)
        self.assertEqual(prior["basis_commit"], historical["basis"]["commit"])
        self.assertNotEqual(self.value["basis"]["commit"], prior["basis_commit"])
        airlock = self.value["airlock"]
        self.assertEqual(airlock["packet_path"], historical["airlock"]["packet_path"])
        self.assertEqual(airlock["packet_sha256"], historical["airlock"]["packet_sha256"])
        packet = (ROOT / airlock["packet_path"]).read_bytes()
        self.assertEqual(sha256(packet).hexdigest(), airlock["packet_sha256"])
        for key in ("scope", "case_count", "expected_only", "evidence"):
            self.assertEqual(airlock[key], historical["airlock"][key])
        self.assertEqual(sum(airlock["expected_only"].values()), airlock["case_count"])
        self.assertIsNone(airlock["observed_model_outcomes"])
        self.assertEqual(len(airlock["evidence"]), 7)
        self.assertTrue(all(item is None for item in airlock["evidence"].values()))
        self.assertEqual(self.value["authority"], historical["authority"])
        self.assertEqual(self.value["native_lanes"], historical["native_lanes"])
        self.assertEqual(self.value["criteria"], [
            {key: row[key] for key in ("id", "status", "gap")} for row in historical["criteria"]
        ])

    def test_merge_success_does_not_promote_scoped_or_native_evidence(self):
        value = self.value
        self.assertEqual((value["state"], value["decision"], value["binding"]), ("HOLD", "DENY", "UNBOUND"))
        self.assertTrue(all(flag is False for flag in value["authority"].values()))
        self.assertEqual(value["native_lanes"], dict.fromkeys(("qwen", "tshark", "zeek", "suricata"), "NOT_RUN"))
        self.assertEqual(value["independent_review"], "NOT_RECORDED")
        self.assertEqual(value["owner_acceptance"], "NOT_RECORDED")
        self.assertTrue(all(row["status"] == "OPEN" for row in value["criteria"]))
        integration = value["integration"]
        self.assertEqual(integration["original_disposition"], "closed_unmerged")
        self.assertEqual(integration["original_ci"]["conclusion"], "failure")
        self.assertEqual(integration["merge_ci"]["conclusion"], "success")
        self.assertNotEqual(integration["merge_commit"], value["basis"]["commit"])
        workflows = {row["name"]: row for row in value["baseline_workflows"]}
        self.assertEqual(len(workflows), len(value["baseline_workflows"]))
        self.assertEqual(workflows["CI"]["status"], "queued")
        self.assertIsNone(workflows["CI"]["conclusion"])
        scope = value["scoped_evidence"]
        self.assertEqual(workflows["Qwen zero-effect acceptance"]["run_id"], scope["qwen_run_id"])
        self.assertEqual(workflows["Stage 0 package projection parity"]["run_id"], scope["package_projection_run_id"])
        for name in ("Qwen zero-effect acceptance", "Stage 0 package projection parity"):
            self.assertEqual(workflows[name]["status"], "completed")
            self.assertEqual(workflows[name]["conclusion"], "success")
        self.assertEqual(scope["parity"], "scoped_source_installed_equivalence")
        self.assertEqual(scope["individual_receipt_parity"], "NOT_RUN")
        self.assertIsNone(scope["tripwire_counts"])
        self.assertIn("native_code_and_whole_process_effects", scope["exclude"])
        self.assertGreater(scope["control_scopes"], 0)
        self.assertEqual(scope["guarded_call_attempts"], 0)
