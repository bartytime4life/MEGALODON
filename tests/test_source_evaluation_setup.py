"""Pure and temporary-directory source setup controls; no installation."""
import os
from pathlib import Path
import sys
from unittest.mock import patch

import pytest

from tools import source_evaluation_setup as setup


@pytest.mark.parametrize(("system", "machine", "version", "supported"), [
    ("win32", "AMD64", (3, 13), True),
    ("win32", "ARM64", (3, 13), False),
    ("darwin", "arm64", (3, 12), True),
    ("darwin", "x86_64", (3, 12), True),
    ("darwin", "arm64", (3, 14), True),
    ("darwin", "x86_64", (3, 14), True),
    ("darwin", "arm64", (3, 11), True),
    ("darwin", "x86_64", (3, 11), True),
    ("darwin", "arm64", (3, 10), False),
    ("darwin", "arm64", (3, 13), True),
    ("darwin", "x86_64", (3, 13), True),
    ("darwin", "arm64", (3, 15), True),
    ("darwin", "x86_64", (3, 15), True),
    ("darwin", "arm64", (3, 16), False),
    ("win32", "AMD64", (3, 14), False),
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


class _FakeLibSystem:
    def __init__(self, result, translated=0, error=0):
        self.result, self.translated, self.error = result, translated, error

    def sysctlbyname(self, name, value, size, new, new_size):
        assert name == b"sysctl.proc_translated"
        value._obj.value = self.translated
        setup.ctypes.set_errno(self.error)
        return self.result


@pytest.mark.parametrize(("fake", "expected"), [
    (_FakeLibSystem(0, translated=1), True),
    (_FakeLibSystem(0, translated=0), False),
    (_FakeLibSystem(-1, error=setup.errno.ENOENT), False),  # Intel Mac
])
def test_rosetta_translation_is_detected(fake, expected):
    with patch.object(setup.ctypes, "CDLL", return_value=fake) as cdll:
        assert setup.rosetta_translated("darwin") is expected
    assert cdll.call_args.args == ("/usr/lib/libSystem.B.dylib",)


def test_rosetta_unknown_state_refuses():
    with patch.object(setup.ctypes, "CDLL",
                      return_value=_FakeLibSystem(-1, error=setup.errno.EPERM)):
        with pytest.raises(ValueError):
            setup.rosetta_translated("darwin")


@pytest.mark.parametrize("system", ["win32", "linux"])
def test_rosetta_probe_is_darwin_only(system):
    with patch.object(setup.ctypes, "CDLL") as cdll:
        assert setup.rosetta_translated(system) is False
    cdll.assert_not_called()


@pytest.mark.parametrize("source", [
    "/Volumes/MEGALODON Core Evaluation/checkout",
    "/volumes/External/checkout",
    "/Users/ann/Library/Mobile Documents/com~apple~CloudDocs/checkout",
    "/Users/ann/Library/CloudStorage/Dropbox/checkout",
    "/Users/ann/library/cloudstorage/OneDrive-Personal/checkout",
])
def test_darwin_refuses_mounted_and_synced_locations(source):
    with pytest.raises(ValueError):
        setup.darwin_location(Path(source), Path("/Users/ann"))


@pytest.mark.parametrize(("source", "advisory"), [
    ("/Users/ann/megalodon-evaluation", False),
    ("/Users/ann/Projects/MEGALODON", False),
    ("/Users/ann/Library/Caches-not-sync/checkout", False),
    ("/Users/ann/Desktop/MEGALODON", True),
    ("/Users/ann/Documents/MEGALODON", True),
])
def test_darwin_private_locations(source, advisory):
    result = setup.darwin_location(Path(source), Path("/Users/ann"))
    assert (result is not None) is advisory


def test_darwin_preflight_applies_location_policy(tmp_path):
    root = source_tree(tmp_path)
    with patch.object(setup, "_darwin_home", return_value=tmp_path.resolve()):
        setup.preflight(root, "darwin")
    with patch.object(setup, "_darwin_home", return_value=tmp_path.resolve() / ".."):
        setup.preflight(root, "darwin")
    synced = tmp_path.resolve() / "Library" / "CloudStorage"
    synced.mkdir(parents=True)
    root.rename(synced / root.name)
    with patch.object(setup, "_darwin_home", return_value=tmp_path.resolve()):
        with pytest.raises(ValueError):
            setup.preflight(synced / root.name, "darwin")


def test_unsupported_profile_message_names_what_was_found(capsys):
    with patch.object(setup, "supported_profile", return_value=False):
        assert setup.main(["--check"]) == 2
    err = capsys.readouterr().err
    assert f"found Python {sys.version_info[0]}.{sys.version_info[1]}" in err


ROOT = Path(__file__).resolve().parents[1]


def test_mac_launcher_searches_the_readiness_python_locations():
    from megalodon.macos_readiness import TOOLS

    launcher = (ROOT / "Start-MEGALODON-Evaluation.command").read_text(encoding="utf-8")
    python_files = next(files for name, _, files, _ in TOOLS if name == "python")
    for location in python_files:
        assert location in launcher
    assert 'for name in python3.15 python3.14 python3.13 python3.12 python3.11' in launcher
    assert "sys.version_info[:2] in {(3,11),(3,12),(3,13),(3,14),(3,15)}" in launcher
    # Newest qualified locations are tried first.
    assert (launcher.index("Versions/3.15/") < launcher.index("Versions/3.14/")
            < launcher.index("Versions/3.13/")
            < launcher.index("Versions/3.12/") < launcher.index("Versions/3.11/"))
    assert 'exec "$python_path" -I -B tools/source_evaluation_setup.py "$@"' in launcher
    assert launcher.rstrip().endswith('exec "$python_path" -I -B tools/source_evaluation_setup.py "$@"')
    assert "\r" not in launcher
    for forbidden in ("sudo", "xattr", "spctl", "curl", "brew install", "pip install"):
        assert forbidden not in launcher


def test_mac_qualified_versions_agree_everywhere():
    from megalodon.macos_readiness import TOOLS
    from tools import macos_evaluation_open as opener

    assert opener.DARWIN_PYTHON_VERSIONS == setup.DARWIN_PYTHON_VERSIONS == ((3, 11), (3, 12), (3, 13), (3, 14), (3, 15))
    python_files = next(files for name, _, files, _ in TOOLS if name == "python")
    for major, minor in setup.DARWIN_PYTHON_VERSIONS:
        assert any(path.endswith(f"/python{major}.{minor}") for path in python_files)
