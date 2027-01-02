"""The runner behind the required check must never pass when a test failed, was lost or did not run."""
from collections import Counter
import os
from pathlib import Path
import signal

import pytest

from tools import run_tests_in_parts as runner

pytestmark = pytest.mark.skipif(os.name != "posix", reason="the runner is for Linux and macOS")


@pytest.fixture
def suite(tmp_path):
    (tmp_path / "pyproject.toml").write_text('[tool.pytest.ini_options]\ntestpaths = ["tests"]\naddopts = "-q"\n')
    (tmp_path / "tests/inner").mkdir(parents=True)
    (tmp_path / "tests/test_one.py").write_text(
        "import pytest\n@pytest.mark.parametrize('n', range(3))\ndef test_n(n): pass\n"
        "@pytest.mark.skip(reason='SYNTHETIC_SKIP')\ndef test_skipped(): pass\n")
    (tmp_path / "tests/inner/two_test.py").write_text(
        "import unittest\nclass T(unittest.TestCase):\n    def test_sub(self):\n"
        "        for n in range(2):\n            with self.subTest(n=n): pass\n")
    return tmp_path


def run(suite, capsys):
    code = runner.main(["--workers", "2"], root=suite)
    return code, capsys.readouterr().out


def test_a_clean_suite_passes_and_shows_what_was_skipped(suite, capsys):
    code, out = run(suite, capsys)
    assert code == 0, out
    assert "5 of 5 listed tests ran" in out and "4 passed, 0 failed, 1 skipped" in out
    assert "SYNTHETIC_SKIP" in out


def test_a_file_that_skips_itself_whole_is_named_and_is_not_a_test_that_ran(suite, capsys):
    (suite / "tests/test_other_system.py").write_text(
        "import pytest\npytest.skip('SYNTHETIC_OTHER_SYSTEM', allow_module_level=True)\ndef test_x(): pass\n")
    code, out = run(suite, capsys)
    assert code == 0, out
    assert "5 of 5 listed tests ran" in out and "1 skipped; 1 whole files skipped themselves" in out
    assert "SYNTHETIC_OTHER_SYSTEM" in out


@pytest.mark.parametrize("body, said", [
    ("def test_bad(): assert False, 'SYNTHETIC_FAILURE'\n", "SYNTHETIC_FAILURE"),
    ("import no_such_module_here\n", "no_such_module_here"),
    (f"import os\ndef test_killed(): os.kill(os.getpid(), {int(signal.SIGKILL)})\n", "exit -9"),
    ("import os\ndef test_leaves(): os._exit(0)\n", "1 tests listed, 0 ran"),
    ("# no tests here\n", "exit 5"),
])
def test_anything_but_a_full_clean_run_fails(suite, capsys, monkeypatch, body, said):
    monkeypatch.setattr(runner.split, "__defaults__", (1,))
    (suite / "tests/test_bad.py").write_text(body)
    code, out = run(suite, capsys)
    assert code == 1
    assert said in out and "PROBLEM" in out


def test_a_file_that_no_part_was_given_fails(suite, capsys, monkeypatch):
    found = runner.find_files(suite)
    monkeypatch.setattr(runner, "find_files", lambda root: found[1:])
    code, out = run(suite, capsys)
    assert code == 1 and f"{found[0]}: 1 tests listed, 0 ran" in out


def test_options_and_plugins_from_outside_do_not_reach_a_part(suite, capsys, monkeypatch):
    monkeypatch.setenv("PYTEST_ADDOPTS", "--synthetic-invalid-option")
    monkeypatch.setenv("PYTEST_PLUGINS", "no_such_plugin")
    assert run(suite, capsys)[0] == 0


@pytest.mark.parametrize("size", [1, 3, 10, 5000])
def test_every_real_test_file_is_in_exactly_one_part(size):
    files = runner.find_files(runner.ROOT)
    parts = runner.split(files, size)
    assert Counter(name for part in parts for name in part) == Counter(files)
    assert all(parts) and set(runner.SLOW) <= set(files)
    assert "tests/" + Path(__file__).name in files


def test_a_difference_in_either_direction_is_named():
    assert runner.compare(Counter(a=2, b=1), Counter(a=1, b=1, c=4)) == [
        "a: 2 tests listed, 1 ran", "c: 0 tests listed, 4 ran"]
