import json
import unittest
from tools.abyss import review


def sample(kind, **counts):
    row = dict(scope=1, **counts)
    return {"schema": "abyss-input-v1", "pairs": {kind: {"reference": row, "current": row.copy()}}}


def decision(data):
    return review(json.dumps(data))["registry"][0]["decision"]


class Discovery(unittest.TestCase):
    def test_loss(self):
        d = sample("replay", events=8, scanned_records=10, skipped_records=2)
        d["pairs"]["replay"]["current"].update(events=10, skipped_records=0)
        self.assertEqual(decision(d), "ABSTAIN")

    def test_bad_totals(self):
        with self.assertRaises(ValueError):
            decision(sample("replay", events=11, scanned_records=10, skipped_records=0))

    def test_same_rate(self):
        d = sample("domain", flagged=2, evaluated=10, refused=0)
        d["pairs"]["domain"]["current"].update(flagged=4, evaluated=20)
        self.assertEqual(decision(d), "NO_SIGNAL")
        d["pairs"]["domain"]["current"]["flagged"] = 5
        self.assertEqual(decision(d), "REVIEW")

    def test_trust(self):
        d = sample("trust", findings=0, gaps=0, local_roots=1)
        current = d["pairs"]["trust"]["current"]
        current.update(local_roots=2)
        self.assertEqual(decision(d), "REVIEW")
        current.update(gaps=1)
        self.assertEqual(decision(d), "ABSTAIN")

    def test_scope(self):
        d = sample("feed", hits=1, indicators=5, missing_lists=0)
        d["pairs"]["feed"]["current"].update(scope=2, hits=5)
        self.assertEqual(decision(d), "ABSTAIN")

    def test_reject(self):
        for raw in ('{"pairs":{},"pairs":{}}', ' ' * 65537,
                    json.dumps(sample("feed", hits=True, indicators=1, missing_lists=0)),
                    json.dumps(sample("trust", findings=1, gaps=0, local_roots=1, path="private"))):
            with self.assertRaises(ValueError):
                review(raw)

    def test_order(self):
        d = sample("feed", hits=0, indicators=10, missing_lists=0)
        d["pairs"].update(sample("trust", findings=1, gaps=0, local_roots=0)["pairs"])
        d["pairs"]["trust"]["current"]["findings"] = 2
        result = review(json.dumps(d))
        self.assertEqual(result, review(json.dumps(d, sort_keys=True)))
        self.assertEqual(result["registry"][0]["specialist"], "trust")
