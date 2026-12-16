"""Runner, transaction, cancellation and retention checks for workstation validation."""
from contextlib import closing
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from tools import workstation_soak as soak


class WorkstationSoak(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)

    def test_interrupted_child_retains_only_committed_rows(self):
        path = self.root / "fixture.db"
        with closing(sqlite3.connect(path)) as db:
            db.execute("CREATE TABLE events (id INTEGER PRIMARY KEY)")
            db.executemany("INSERT INTO events VALUES (?)", [(i,) for i in range(100)])
            db.commit()
        soak._interrupt(self.root)
        with closing(sqlite3.connect(path)) as db:
            self.assertEqual(list(db.execute("SELECT id FROM events ORDER BY id")), [(i,) for i in range(100)])

    def test_store_recovery(self):
        result, = soak.run(self.root, 1)
        if result["state"] == "BLOCKED" and "ancestry" in result["detail"]:
            self.skipTest(result["detail"])
        self.assertEqual(result["state"], "PASS", result)
        samples = [json.loads(line) for line in (self.root / "soak.jsonl").read_text().splitlines()]
        self.assertEqual(samples[-1], result["metrics"])
        self.assertEqual(samples[-1]["rows_purged"], 100)
        self.assertEqual(samples[-1]["recovered_transactions"], 1)
        self.assertEqual(len(list(self.root.iterdir())), 1)

    def test_cancel_retains_partial_sample(self):
        with patch.object(soak, "_cycle") as cycle, patch.object(soak.time, "sleep", side_effect=KeyboardInterrupt):
            def first(path, index):
                path.touch()
                return True
            cycle.side_effect = first
            with self.assertRaises(KeyboardInterrupt):
                soak.run(self.root, 300)
        self.assertEqual(json.loads((self.root / "soak.jsonl").read_text())["cycles"], 1)
        self.assertEqual(len(list(self.root.iterdir())), 1)

    def test_failed_cycle(self):
        with patch.object(soak, "_cycle", side_effect=ValueError("unexpected")):
            self.assertEqual(soak.run(self.root, 1)[0]["state"], "FAIL")

    def test_bounds_and_reserve(self):
        for value in [False, -1, 0, 604801]:
            with self.assertRaises(ValueError):
                soak.run(self.root, value)
        with patch.object(soak.shutil, "disk_usage") as usage, patch.object(soak, "_cycle") as cycle:
            usage.return_value.free = 0
            self.assertEqual(soak.run(self.root, 1)[0]["state"], "BLOCKED")
            cycle.assert_not_called()
