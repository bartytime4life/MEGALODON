"""Synthetic metadata only; no actual corpus, transcript or provider."""
import copy
import unittest

from tools import local_ai_help_handoff as handoff


def fixture():
    spec = {
        "schema": handoff.SPEC_SCHEMA,
        "source_sha256": "1" * 64,
        "questions_sha256": "2" * 64,
        "key_sha256": "3" * 64,
        "session_id": "4" * 32,
    }
    pin = handoff.spec_digest(spec)
    result = {
        "schema": handoff.RESULT_SCHEMA,
        "spec_sha256": pin,
        "session_id": spec["session_id"],
        "review_sha256": "5" * 64,
        "attempts": [{"round": r, "case_id": f"T{i:02d}", "record_sha256": "6" * 64}
                     for r in range(1, 4) for i in range(1, 33)],
    }
    return spec, result, pin


class HandoffTests(unittest.TestCase):
    def test_complete_references_do_not_grant_authority(self):
        spec, result, pin = fixture()
        receipt = handoff.compare(spec, result, expected_spec_sha256=pin)
        self.assertTrue(receipt["all_references_present"])
        self.assertEqual(receipt["referenced_slots"], 96)
        self.assertEqual(receipt["binding_status"], "UNBOUND")
        self.assertEqual(receipt["release_status"], "HOLD")
        for flag in ("referenced_bytes_verified", "independent_review_authenticated",
                     "qualification_complete", "operational_ai_authorized"):
            self.assertIs(receipt[flag], False)
        self.assertNotIn(pin, str(receipt))

    def test_missing_references_are_counted(self):
        spec, result, pin = fixture()
        result["attempts"][0]["record_sha256"] = None
        result["review_sha256"] = None
        receipt = handoff.compare(spec, result, expected_spec_sha256=pin)
        self.assertEqual(receipt["missing_slots"], 1)
        self.assertFalse(receipt["all_references_present"])

    def test_order_independent(self):
        spec, result, pin = fixture()
        first = handoff.compare(spec, result, expected_spec_sha256=pin)
        result["attempts"].reverse()
        self.assertEqual(first, handoff.compare(spec, result, expected_spec_sha256=pin))

    def test_invalid_or_mismatched_records(self):
        spec, result, pin = fixture()
        for name in ("source_sha256", "questions_sha256", "key_sha256", "session_id"):
            changed = copy.deepcopy(spec)
            changed[name] = "a" * len(spec[name])
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "^HELP_HANDOFF_INVALID$"):
                handoff.compare(changed, result, expected_spec_sha256=pin)
        for mutate in (
            lambda r: r.update(spec_sha256="7" * 64),
            lambda r: r.update(session_id="8" * 32),
            lambda r: r["attempts"].pop(),
            lambda r: r["attempts"].__setitem__(1, r["attempts"][0]),
            lambda r: r["attempts"][0].update(round=True),
            lambda r: r["attempts"][0].update(record_sha256="bad"),
            lambda r: r.update(extra="PRIVATE"),
            lambda r: r.update(review_sha256=[]),
        ):
            changed = copy.deepcopy(result)
            mutate(changed)
            with self.assertRaisesRegex(ValueError, "^HELP_HANDOFF_INVALID$"):
                handoff.compare(spec, changed, expected_spec_sha256=pin)
