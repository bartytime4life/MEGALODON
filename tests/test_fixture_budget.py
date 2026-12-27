"""Offline budget arithmetic. No repository or actual large files required."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import fixture_budget as budget


class FixtureBudget(unittest.TestCase):
    raw = b"100644 blob a 9\tmegalodon/example\0" + b"100755 blob b 4\tdocs/a b\0" + b"100644 blob b 4\tdocs/c\0"

    def test_duplicate_paths_count_and_runtime_is_separate(self):
        data = budget.project(self.raw)
        self.assertEqual((data["fixture_files"], data["fixture_bytes"]), (2, 8))
        self.assertEqual((data["runtime_bytes"], data["repeated_blob_bytes"]), (9, 4))

    def test_limits_are_inclusive(self):
        slots = budget.parity.MAX_INPUT_FILES - 2
        self.assertTrue(budget.project(self.raw, [0] * slots)["fits"])
        self.assertFalse(budget.project(self.raw, [0] * (slots + 1))["fits"])
        maximum = budget.parity.package.MAX_FILE
        self.assertFalse(budget.project(self.raw, [maximum + 1])["fits"])
        parts, tail = divmod(budget.parity.MAX_INPUT_BYTES - 8, maximum)
        extra = [maximum] * parts + [tail]
        self.assertTrue(budget.project(self.raw, extra)["fits"])
        self.assertFalse(budget.project(self.raw, extra + [1])["fits"])

    def test_reject_invalid_input(self):
        for raw in (self.raw[:-1], b"120000 blob a 4\tlink\0"):
            with self.assertRaises(ValueError):
                budget.project(raw)
        with self.assertRaises(ValueError):
            budget.project(self.raw, [-1])
        with self.assertRaises(ValueError):
            budget.inspect_tree("--help")
