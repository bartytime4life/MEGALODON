"""Check the historical synthetic-only snapshot, never a runtime admission path."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]


class AirlockSnapshotTests(unittest.TestCase):
    def test_frozen_inputs_and_denominators(self):
        packet = json.loads((ROOT / "docs/plans/qwen-airlock-20261222.json").read_bytes())
        corpus = ROOT / "contracts/local-model-evaluation/v1/fixtures/offline-v1"
        raw = (corpus / "manifest.json").read_bytes()
        manifest = json.loads(raw)
        self.assertEqual(sha256(raw).hexdigest(), packet["manifest_sha256"])
        self.assertEqual(sha256((corpus / "cases.json").read_bytes()).hexdigest(), packet["corpus_sha256"])
        for key in ("candidate", "corpus_id", "corpus_sha256"):
            self.assertEqual(manifest[key], packet[key])
        self.assertEqual(packet["scope"], manifest["evidence_class"])
        self.assertEqual(packet["scope"], "synthetic_fixture")
        rows = manifest["cases"]
        self.assertEqual(len(rows), packet["case_count"])
        self.assertEqual(len({row["case_id"] for row in rows}), 28)
        self.assertEqual(Counter(row["expected_outcome"] for row in rows), packet["expected_only"])
        binding = json.loads((ROOT / "config/model-bindings/qwen.unbound.json").read_bytes())
        canonical = json.dumps(binding, sort_keys=True, separators=(",", ":")).encode("ascii")
        self.assertEqual(sha256(canonical).hexdigest(), packet["candidate"]["binding_sha256"])
        self.assertEqual(binding["status"], packet["binding"])
        self.assertEqual(binding["operator_decision"]["status"], "NOT_RECORDED")

    def test_no_promotion_or_implicit_authority(self):
        packet = json.loads((ROOT / "docs/plans/qwen-airlock-20261222.json").read_bytes())
        self.assertEqual((packet["state"], packet["decision"], packet["binding"]), ("HOLD", "DENY", "UNBOUND"))
        self.assertEqual(packet["reason"], "OWNER_MODEL_BINDING_NOT_RECORDED")
        self.assertEqual(packet["native_lanes"], dict.fromkeys(("qwen", "zeek", "tshark", "suricata"), "NOT_RUN"))
        gaps = ("owner_freeze_and_signing", "authenticated_model_provenance", "loaded_runtime_bytes",
                "model_execution_evidence", "provider_containment", "independent_security_review", "owner_acceptance")
        self.assertEqual(packet["evidence"], dict.fromkeys(gaps))
        flags = ("egress", "background_model", "model_execution", "host_control", "installation",
                 "release", "deployment", "detector", "response")
        self.assertEqual(set(packet["authority"]), set(flags))
        for key in flags:
            self.assertIs(packet["authority"][key], False)
