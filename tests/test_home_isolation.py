"""Tests run in an empty home of their own (tests/conftest.py), so none reads this machine's MEGALODON baselines."""
from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys


def test_each_test_has_an_empty_home_of_its_own():
    home = Path.home()
    assert home.name.startswith(("megalodon-test-home-", "home")), home
    assert os.environ["HOME"] == str(home)
    assert not (home / ".config").exists(), "nothing of this machine's ~/.config is visible"
    (home / ".config").mkdir()


def test_what_one_test_leaves_in_its_home_is_gone_for_the_next():
    assert not (Path.home() / ".config").exists()


def test_child_inherits_an_empty_private_home(tmp_path):
    code = """
import os
from pathlib import Path

home = Path.home()
assert home == Path(os.environ["HOME"])
assert home.name.startswith(("megalodon-test-home-", "home"))
assert not (home / ".config" / "megalodon" / "tamper.json").exists()
assert not (home / ".config" / "megalodon" / "process-allow.json").exists()
"""
    subprocess.run([sys.executable, "-I", "-B", "-c", code], cwd=tmp_path, timeout=5, check=True)
