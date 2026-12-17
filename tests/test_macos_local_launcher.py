"""Checkout-local launcher checks. No Finder window or Homebrew installation."""
from pathlib import Path
import plistlib
import shutil
import struct
import subprocess
import sys
from unittest.mock import Mock

import pytest

from megalodon import execution_boundary
from tools import macos_build_launcher as builder, macos_evaluation_open as opener

ROOT = Path(__file__).resolve().parents[1]


def test_app_uses_only_the_reviewed_artwork():
    image = (ROOT / "packaging/macos/megalodon-icon.png").read_bytes()
    icon = builder.icon(image)
    assert struct.unpack(">4sI4sI", icon[:16]) == (b"icns", len(icon), b"ic10", len(icon) - 8)
    assert icon[16:] == image
    with pytest.raises(ValueError, match="icon"):
        builder.icon(image[:-1])


def test_refuse_foreign_or_stale_environment(tmp_path):
    installed = tmp_path / ".venv/site-packages/megalodon"
    source = tmp_path / "megalodon"
    source.mkdir()
    installed.mkdir(parents=True)
    with pytest.raises(ValueError, match="wrong installation"):
        builder._check_package(tmp_path, ROOT / "megalodon")
    for name in ("dashboard_macos.py", "dashboard_macos_sample.py", "dashboard.py", "dashboard_settings.py",
                 "dashboard_signin.py", "cli.py", "execution_boundary.py"):
        for folder in (source, installed):
            (folder / name).write_text(name)
    builder._check_package(tmp_path, installed)
    for name in ("dashboard_macos.py", "dashboard_macos_sample.py"):
        (installed / name).write_text("previous release")
        with pytest.raises(ValueError, match="stale"):
            builder._check_package(tmp_path, installed)
        (installed / name).write_text(name)


def test_builder_refuses_stage0_before_work(monkeypatch, tmp_path):
    monkeypatch.setattr(execution_boundary, "_stage0_selected", True)
    run = Mock()
    monkeypatch.setattr(builder, "_run", run)
    with pytest.raises(execution_boundary.Stage0Denied):
        builder.build(tmp_path)
    run.assert_not_called()
    assert not list(tmp_path.iterdir())


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX directory checks and file modes")
def test_app_is_built_in_place_only_once(monkeypatch, tmp_path):
    root = tmp_path.resolve()
    for path in (root, root / ".venv", root / ".venv/bin", root / "tools", root / "packaging"):
        path.mkdir(exist_ok=True, mode=0o700)
    shutil.copytree(ROOT / "packaging/macos", root / "packaging/macos")
    monkeypatch.setattr(builder.sys, "platform", "darwin")
    monkeypatch.setattr(builder.sys, "prefix", str(root / ".venv"))
    if root.stat().st_uid == 0:
        pytest.skip("ordinary checkout required")
    monkeypatch.setattr(builder, "_check_package", Mock())
    run = Mock()
    monkeypatch.setattr(builder, "_run", run)
    builder.build(root)
    app = root / "MEGALODON.app"
    info = plistlib.loads((app / "Contents/Info.plist").read_bytes())
    assert info["MEGALODONCheckout"] == f"{root.stat().st_dev}:{root.stat().st_ino}"
    assert info["CFBundleIdentifier"] == "org.megalodon.local-sample"
    assert [call.args[:2] for call in run.call_args_list[:3]] == [
        ("/usr/bin/xcrun", "swiftc"), ("/usr/bin/codesign", "--force"), ("/usr/bin/codesign", "--verify")]
    assert run.call_args_list[-1].args[-1] == "--self-test"
    with pytest.raises(FileExistsError):
        builder.build(root)
    assert run.call_count == 4


@pytest.mark.skipif(sys.platform == "win32", reason="macOS launcher uses POSIX timers")
def test_parent_watch_refuses_a_mismatch_and_restores_signal(monkeypatch):
    monkeypatch.setenv("MEGALODON_APP_PARENT", "100")
    monkeypatch.setattr(opener.os, "getppid", lambda: 101)
    timer, handler = Mock(), Mock()
    monkeypatch.setattr(opener.signal, "signal", handler)
    monkeypatch.setattr(opener.signal, "setitimer", timer)
    with pytest.raises(ValueError, match="launcher unavailable"), opener._watch_launcher():
        pytest.fail("wrong launcher admitted")
    timer.assert_not_called()
    monkeypatch.setattr(opener.os, "getppid", lambda: 100)
    with pytest.raises(KeyboardInterrupt), opener._watch_launcher():
        watch = handler.call_args.args[1]
        watch()
        monkeypatch.setattr(opener.os, "getppid", lambda: 1)
        watch()
    handler.assert_called_with(opener.signal.SIGALRM, handler.return_value)
    timer.assert_called_with(opener.signal.ITIMER_REAL, 0)


def test_mac_setup_entry_is_packaged_and_rejects_options():
    path = ROOT / "Setup-MEGALODON-Mac.command"
    assert "include " + path.name in (ROOT / "MANIFEST.in").read_text()
    if sys.platform == "win32":
        return
    assert path.stat().st_mode & 0o100
    subprocess.run(["/bin/bash", "-n", path], timeout=5, check=True)
    assert subprocess.run(["/bin/bash", path, "--invalid"], timeout=5, check=False).returncode == 2
