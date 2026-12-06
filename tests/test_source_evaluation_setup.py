"""Pure and temporary-directory source setup controls; no installation."""
import os
from pathlib import Path
from unittest.mock import patch

import pytest

from tools import source_evaluation_setup as setup


@pytest.mark.parametrize(("system", "machine", "version", "supported"), [
    ("win32", "AMD64", (3, 13), True),
    ("win32", "ARM64", (3, 13), False),
    ("darwin", "arm64", (3, 12), True),
    ("darwin", "x86_64", (3, 12), True),
    ("darwin", "arm64", (3, 11), False),
    ("linux", "x86_64", (3, 12), False),
])
def test_profiles(system, machine, version, supported):
    assert setup.supported_profile(system, machine, version) is supported


def source_tree(tmp_path):
    root = tmp_path.resolve() / "private checkout"
    root.mkdir(mode=0o700)
    (root / "pyproject.toml").touch()
    (root / "megalodon").mkdir()
    (root / "megalodon" / "__init__.py").touch()
    return root


@pytest.mark.parametrize("system", ["win32", "darwin"])
def test_preflight_refuses_existing_environment(tmp_path, system):
    root = source_tree(tmp_path)
    setup.preflight(root, system)
    (root / ".venv").mkdir()
    with pytest.raises(ValueError):
        setup.preflight(root, system)


@pytest.mark.parametrize("system", ["win32", "darwin"])
def test_fixed_command_sequence(tmp_path, system):
    root = source_tree(tmp_path)
    calls = setup.commands(root, system, "reviewed-python")
    assert calls[0] == ["reviewed-python", "-I", "-m", "venv", str(root / ".venv")]
    expected = root / ".venv" / (
        "Scripts/python.exe" if system == "win32" else "bin/python"
    )
    assert all(command[0] == str(expected) for command in calls[1:])
    assert calls[1][1:] == ["-I", "-m", "pip", "install", "--no-deps", "--index-url",
                            "https://pypi.org/simple", "."]
    assert calls[-2][1:] == ["-I", "-m", "pip", "check"]
    assert calls[-1][1:] == ["-I", "-m", "megalodon", "--help"]


def test_environment_discards_destination_overrides():
    with patch.dict(os.environ, {"PIP_TARGET": "outside", "PIP_EXTRA_INDEX_URL": "unreviewed",
                                 "PYTHONPATH": "outside"}, clear=False):
        env = setup._environment()
    assert "PIP_TARGET" not in env and "PIP_EXTRA_INDEX_URL" not in env and "PYTHONPATH" not in env
    assert env["PIP_CONFIG_FILE"] == os.devnull


def test_install_stops_on_first_failure(tmp_path):
    root = source_tree(tmp_path)
    with patch.object(setup.subprocess, "run", side_effect=OSError("synthetic")) as run:
        with pytest.raises(OSError):
            setup.install(root, "darwin")
    assert run.call_count == 1
    assert run.call_args.kwargs["check"] is True
    assert run.call_args.kwargs["cwd"] == root


def test_install_existing_environment_runs_nothing(tmp_path):
    root = source_tree(tmp_path)
    (root / ".venv").mkdir()
    with patch.object(setup.subprocess, "run") as run:
        with pytest.raises(ValueError):
            setup.install(root, "darwin")
    run.assert_not_called()
