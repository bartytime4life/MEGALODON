"""Tests run in an empty home of their own (tests/conftest.py), so none reads this machine's MEGALODON baselines."""
from __future__ import annotations

import os
from pathlib import Path


def test_each_test_has_an_empty_home_of_its_own():
    home = Path.home()
    assert home.name.startswith(("megalodon-test-home-", "home")), home
    assert os.environ["HOME"] == str(home)
    assert not (home / ".config").exists(), "nothing of this machine's ~/.config is visible"
    (home / ".config").mkdir()


def test_what_one_test_leaves_in_its_home_is_gone_for_the_next():
    assert not (Path.home() / ".config").exists()
