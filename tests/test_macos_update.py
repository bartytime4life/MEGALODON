"""Finder workflow with fake release, package and consent providers."""

import io
import os
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from megalodon import desktop_maintenance as desktop, execution_boundary
from tools import macos_update as mac, macos_update_brew as brew, source_evaluation_setup as setup

OLD, NEW = "a" * 40, "b" * 40


@pytest.fixture
def session(monkeypatch):
    monkeypatch.setattr(mac, "_owner", lambda: None)
    monkeypatch.setattr(setup, "supported_profile", lambda *args: True)
    monkeypatch.setattr(setup, "rosetta_translated", lambda *args: False)
    state = SimpleNamespace(status=[], git=Mock(return_value=OLD), verified=Mock(return_value=NEW),
                            build=Mock(return_value="update-bbbbbbbbbbbb-12345678"),
                            approve=Mock(return_value=True), discover=Mock(return_value=("clamav", "git")),
                            upgrade=Mock())
    monkeypatch.setattr(mac, "_emit", state.status.append)
    monkeypatch.setattr(mac, "_verified", state.verified)
    monkeypatch.setattr(mac, "_build", state.build)
    monkeypatch.setattr(mac, "_approved", state.approve)
    monkeypatch.setattr(mac, "_checkout", state.git)
    monkeypatch.setattr(brew, "discover", state.discover)
    monkeypatch.setattr(brew, "upgrade", state.upgrade)
    return state


def test_review_pins_offer_before_both_operations(session):
    assert mac.run(True) == 0
    session.approve.assert_called_once_with(f"review {OLD} {NEW} clamav git")
    session.build.assert_called_once_with(NEW)
    session.upgrade.assert_called_once_with(("clamav", "git"))
    assert session.status == ["local", "github", "inventory", "recheck", "built update-bbbbbbbbbbbb-12345678",
                              "packages", "done"]


def test_current_app_still_allows_separate_tool_upgrade(session):
    session.git.return_value = NEW
    assert mac.run(True) == 0
    session.build.assert_not_called()
    session.upgrade.assert_called_once_with(("clamav", "git"))


def test_app_only_never_probes_brew(session):
    assert mac.run(False) == 0
    session.build.assert_called_once_with(NEW)
    session.git.return_value = NEW
    assert mac.run(False) == 0 and session.status[-1] == "current"
    session.approve.assert_called_once_with(f"review {OLD} {NEW}")
    session.discover.assert_not_called()
    session.upgrade.assert_not_called()


def test_declined_plan_preserves_both(session):
    session.approve.return_value = False
    assert mac.run(True) == 0 and session.status[-1] == "cancelled"
    session.build.assert_not_called()
    session.upgrade.assert_not_called()


def test_moving_main_or_failed_build_cannot_start_tool_upgrade(session):
    session.verified.side_effect = [NEW, "c" * 40]
    with pytest.raises(ValueError, match="changed"):
        mac.run(True)
    session.build.assert_not_called()
    session.verified.side_effect = None
    session.build.side_effect = OSError
    with pytest.raises(OSError):
        mac.run(True)
    session.upgrade.assert_not_called()


def test_tool_failure_after_build_cannot_report_completion(session):
    session.upgrade.side_effect = ValueError
    with pytest.raises(ValueError):
        mac.run(True)
    assert session.status[-2:] == ["built update-bbbbbbbbbbbb-12345678", "packages"]


def test_only_exact_confirmation_from_window(monkeypatch):
    plan = f"review {OLD} {NEW} clamav"
    monkeypatch.setattr(mac.select, "select", lambda *args: ([1], [], []))
    for response in ("", "yes", "approve " + plan + " git", "approve " + plan):
        stdin = SimpleNamespace(buffer=io.BytesIO((response + "\n").encode()))
        monkeypatch.setattr(mac.sys, "stdin", stdin)
        assert mac._approved(plan) == (response == "approve " + plan)
    monkeypatch.setattr(mac.select, "select", lambda *args: ([], [], []))
    assert not mac._approved(plan)


def test_no_owner_or_stage_zero_refuses_before_git(monkeypatch):
    remote = Mock()
    monkeypatch.setattr(desktop, "_github", remote)
    monkeypatch.delenv("MEGALODON_APP_PARENT", raising=False)
    assert mac.main() == 2
    monkeypatch.setattr(execution_boundary, "_stage0_selected", True)
    with pytest.raises(execution_boundary.Stage0Denied):
        mac.run(True)
    remote.assert_not_called()


@pytest.mark.skipif(os.name != "posix", reason="private Mac directories")
def test_build_uses_only_fresh_checkout_and_keeps_baseline(tmp_path, monkeypatch):
    home = tmp_path.resolve()
    parent = home / "MEGALODON-Evaluations"
    parent.mkdir(mode=0o700)
    old = parent / "old"
    old.mkdir()
    baseline = old / ".macos-support"
    baseline.write_bytes(b"keep")
    monkeypatch.setattr(mac, "_owner", lambda: None)
    monkeypatch.setattr(setup, "_darwin_home", lambda: home)
    monkeypatch.setattr(setup, "darwin_location", lambda *args: None)
    monkeypatch.setattr(setup, "preflight", Mock())
    staged, commands = [], []

    def stage(folder, sha):
        assert sha == NEW and folder.parent == parent and folder != old
        staged.append(folder)
        (folder / "tools").mkdir(mode=0o700)
        (folder / "tools/macos_build_launcher.py").touch()

    def run(argv, **kwargs):
        assert kwargs["cwd"] == staged[0] and not kwargs.get("shell")
        assert kwargs["stdin"] == kwargs["stdout"] == kwargs["stderr"] == mac.subprocess.DEVNULL
        commands.append(argv)
        if argv[-1] == "tools/macos_build_launcher.py":
            (staged[0] / "MEGALODON.app").mkdir(mode=0o700)

    monkeypatch.setattr(desktop, "_stage_source", stage)
    monkeypatch.setattr(mac.subprocess, "run", run)
    assert mac._build(NEW) == staged[0].name
    assert commands[:4] == list(setup.commands(staged[0], "darwin", mac.sys.executable))
    assert commands[-1] == [str(staged[0] / ".venv/bin/python"), "-IB", "tools/macos_build_launcher.py"]
    assert baseline.read_bytes() == b"keep"
    (home / "link").symlink_to(parent)
    with pytest.raises(ValueError):
        mac._private(home / "link")


def test_finder_and_native_worker_share_one_formula_order():
    swift = (Path(__file__).resolve().parents[1] / "packaging/macos/LocalLauncher.swift").read_text()
    assert "static let supported = [" + ", ".join(f'"{name}"' for name in brew.FORMULAE) + "]" in swift
    assert '"Update MEGALODON…"' in swift and '"tools/macos_update.py"' in swift
    assert "updater.isEnabled = start.isEnabled && !awaitingConsent && currentCheck == nil" in swift
    assert "if updating { return .terminateCancel }" in swift
