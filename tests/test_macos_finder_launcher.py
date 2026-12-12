"""Exercise the Finder handoff without launching a UI, network or host services."""
import json
from pathlib import Path
import shutil
import subprocess
import sys
from unittest.mock import Mock

import pytest

from tools import macos_evaluation_open as opener

ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize("choice", [0, 10, 11, 2, -9])
def test_finder_confirmation_before_any_sample(tmp_path, monkeypatch, choice):
    contents = tmp_path / "MEGALODON.app/Contents"
    monkeypatch.setattr(opener, "__file__", str(contents / "Resources/macos_evaluation_open.py"))
    monkeypatch.setattr(opener, "_require_environment", Mock())
    monkeypatch.setattr(opener.sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(opener.sys.stdout, "isatty", lambda: True)
    sample, view = opener.commands(sys.executable)
    receipt = json.dumps(dict(status="completed", source="sample", processed=13,
                              termination_reason="source_exhausted"))
    start = Mock(side_effect=[subprocess.CompletedProcess([], choice),
                              subprocess.CompletedProcess([], 0, receipt),
                              subprocess.CompletedProcess([], 0)])
    monkeypatch.setattr(opener.subprocess, "run", start)
    if choice in (2, -9):
        with pytest.raises(ValueError, match="confirmation unavailable"):
            opener.run(tmp_path, finder=True)
    else:
        assert opener.run(tmp_path, finder=True) == 0
    calls = start.call_args_list
    assert calls[0].args[0] == [str(contents / "MacOS/MEGALODON"), "--confirm"]
    assert len(calls) == (3 if choice == 0 else 1)
    if choice == 0:
        assert calls[1].args[0] == sample
        assert calls[2].args[0] == view + ["--open-browser"]
        assert "--require-sign-in" in view and "--no-auto-companions" in view
        assert calls[1].kwargs["cwd"] == calls[2].kwargs["cwd"]
    assert not list(tmp_path.iterdir())


def test_launcher_recipe_ships_with_the_source():
    # The roundtrip below runs only on macOS; this runs everywhere, including from the unpacked sdist.
    launcher = ROOT / "packaging/macos/launcher"
    for name in ("Launcher.swift", "Start.command", "build.py"):
        assert (launcher / name).is_file(), name


@pytest.mark.skipif(sys.platform != "darwin", reason="native Finder app recipe")
def test_native_launcher_roundtrip(tmp_path):
    if not shutil.which("swiftc"):
        pytest.skip("Swift compiler required")
    app = tmp_path / "MEGALODON.app"
    build = ROOT / "packaging/macos/launcher/build.py"
    subprocess.run([sys.executable, "-I", "-B", str(build), str(app)], check=True, timeout=180)
    archive = tmp_path / "Launcher.zip"
    subprocess.run(["/usr/bin/ditto", "-c", "-k", "--keepParent", app, archive], check=True)
    restored = tmp_path / "round trip"
    subprocess.run(["/usr/bin/ditto", "-x", "-k", archive, restored], check=True)
    copy = restored / app.name
    subprocess.run(["/usr/bin/codesign", "--verify", "--strict", copy], check=True)
    executable = copy / "Contents/MacOS/MEGALODON"
    subprocess.run([executable, "--self-test"], check=True)
    for action in ("--session", "--confirm", "--unexpected"):
        assert subprocess.run([executable, action], stdin=subprocess.DEVNULL, timeout=5).returncode == 2
    icon = copy / "Contents/Resources/MEGALODON.icns"
    result = subprocess.check_output(["/usr/bin/sips", "-g", "pixelWidth", icon], text=True)
    assert "pixelWidth: 1024" in result
    assert (copy / "Contents/Resources/macos_evaluation_open.py").read_bytes() == (
        ROOT / "tools/macos_evaluation_open.py").read_bytes()
