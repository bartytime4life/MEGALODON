"""Candidate kits bind bytes and external source pins without execution."""
import hashlib
from pathlib import Path
import tempfile
import unittest

from tools.installer_kit import stage, verify


COMMIT = "a" * 40
TREE = "b" * 40


class TestInstallerKit(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        root = Path(self.temporary.name)
        self.wheel = root / "megalodon_defense-0.1.0-py3-none-any.whl"
        self.wheel.write_bytes(b"synthetic wheel placeholder; never installed")
        self.kit = root / "kit"
        stage(self.wheel, self.kit, COMMIT, TREE)
        self.manifest = hashlib.sha256((self.kit / "candidate.json").read_bytes()).hexdigest()

    def test_verify_closed_kit(self):
        record = verify(self.kit, COMMIT, TREE, self.manifest)
        self.assertFalse(record["release_authorized"])
        self.assertEqual(record["wheel"], self.wheel.name)
        self.assertEqual(record["wheel_sha256"], hashlib.sha256(self.wheel.read_bytes()).hexdigest())

    def test_wrong_pin_refused(self):
        for commit, tree, digest in (
            ("c" * 40, TREE, self.manifest),
            (COMMIT, "c" * 40, self.manifest),
            (COMMIT, TREE, "0" * 64),
        ):
            with self.subTest(commit=commit, tree=tree, digest=digest), self.assertRaises(ValueError):
                verify(self.kit, commit, tree, digest)

    def test_wheel_tampering_refused(self):
        (self.kit / self.wheel.name).write_bytes(b"changed")
        with self.assertRaises(ValueError):
            verify(self.kit, COMMIT, TREE, self.manifest)

    def test_instruction_tampering_refused(self):
        (self.kit / "START-HERE.txt").write_text("changed", encoding="utf-8")
        with self.assertRaises(ValueError):
            verify(self.kit, COMMIT, TREE, self.manifest)

    def test_extra_file_refused(self):
        (self.kit / "unexpected.txt").touch()
        with self.assertRaises(ValueError):
            verify(self.kit, COMMIT, TREE, self.manifest)

    def test_stage_never_overwrites(self):
        with self.assertRaises(FileExistsError):
            stage(self.wheel, self.kit, COMMIT, TREE)

    def test_stage_refuses_wrong_name(self):
        bad = self.wheel.with_name("other-0.1.0-py3-none-any.whl")
        bad.write_bytes(b"synthetic")
        with self.assertRaises(ValueError):
            stage(bad, self.kit.with_name("other"), COMMIT, TREE)
