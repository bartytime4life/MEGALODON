"""Fixed terminal handoff and package guards with no real process launches."""

import os
import subprocess
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from megalodon import execution_boundary, local_install, support_apps, ubuntu_update as update

PLAN = b"1 upgraded, 0 newly installed, 0 to remove and 1 not upgraded.\nInst git [1] (2)\nConf git (2)\n"


@pytest.mark.parametrize(("app_id", "action"), [("desktop_update", "update"), ("ubuntu_update", "ubuntu")])
def test_only_managed_ubuntu_desktop_can_open_review(tmp_path, monkeypatch, app_id, action):
    paths = local_install.install_paths({"HOME": str(tmp_path)})
    monkeypatch.setattr(update, "__file__", str(paths.current / "venv" / "module.py"))
    monkeypatch.setattr(local_install, "install_paths", lambda: paths)
    monkeypatch.setattr(local_install, "status", lambda selected: (0, {}))
    monkeypatch.setattr(support_apps, "_desktop_reason", lambda: None)
    monkeypatch.setattr(update, "is_ubuntu", lambda: True)
    monkeypatch.setattr(os, "access", lambda path, mode: path == "/usr/bin/gnome-terminal")
    monkeypatch.delenv("MEGALODON_INSTALL_MODE", raising=False)
    runner = Mock()
    launcher = support_apps.SupportAppLauncher(which=lambda app: None, runner=runner)
    assert not launcher.catalog()[app_id]
    monkeypatch.setenv("MEGALODON_INSTALL_MODE", "desktop")
    assert launcher.catalog()[app_id]
    with pytest.raises(support_apps.SupportAppUnavailable):
        launcher.launch(app_id + " --yes")
    runner.assert_not_called()
    assert launcher.launch(app_id)["window_verified"] is False
    runner.assert_called_once_with(
        ["/usr/bin/gnome-terminal", "--", str(paths.manager_launcher), "maintenance", action, "--from-menu"],
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        close_fds=True, start_new_session=True)
    with pytest.raises(support_apps.SupportAppBusy):
        launcher.launch("ubuntu_update" if app_id == "desktop_update" else "desktop_update")
    assert runner.call_count == 1
    monkeypatch.setattr(local_install, "status", lambda selected: (2, {}))
    with pytest.raises(support_apps.SupportAppUnavailable):
        launcher.launch(app_id)


@pytest.fixture
def apt(monkeypatch):
    monkeypatch.setattr(local_install, "_require_supported_user", lambda: None)
    monkeypatch.setattr(update, "is_ubuntu", lambda: True)
    tty = SimpleNamespace(isatty=lambda: True)
    monkeypatch.setattr(update, "sys", SimpleNamespace(stdin=tty, stdout=tty))
    monkeypatch.setattr(os, "isatty", lambda fd: fd == 2)
    for name in ("getuid", "geteuid"):
        monkeypatch.setattr(os, name, lambda: 1000, raising=False)
    state = SimpleNamespace(calls=[], fail=None, plan=PLAN)

    def run(args, **kw):
        assert kw["cwd"] == "/" and "shell" not in kw and "input" not in kw
        assert set(kw["env"]) == {"PATH", "LC_ALL", "TERM"}
        assert "stdin" not in kw and "stderr" not in kw and "-y" not in args
        assert ("stdout" in kw) == ("--simulate" in args)
        state.calls.append(args)
        return SimpleNamespace(returncode=int(len(state.calls) == state.fail), stdout=state.plan)

    monkeypatch.setattr(subprocess, "run", run)
    return state


def test_upgrade_sequence_no_shell_no_automatic_yes(apt):
    update.upgrade_packages()
    prefix = ["/usr/bin/sudo", "--", "/usr/bin/apt-get"]
    assert apt.calls == [
        [*prefix, "update", "--error-on=any"],
        ["/usr/bin/apt-get", "--simulate", "--no-remove", "upgrade"],
        [*prefix, "--no-remove", "upgrade"],
        [*prefix, "check"],
        ["/usr/bin/sudo", "-k"],
    ]


@pytest.mark.parametrize("failure", [1, 2, 3, 4, 5])
def test_failure_stops_and_expires_authorization(apt, failure):
    apt.fail = failure
    with pytest.raises(local_install.InstallError):
        update.upgrade_packages()
    assert len(apt.calls) == min(failure + 1, 5)
    assert apt.calls[-1] == ["/usr/bin/sudo", "-k"]


@pytest.mark.parametrize("name", [b"docker-ce", b"docker.io:amd64", b"containerd.io", b"runc", b"open-webui"])
def test_no_upgrade_for_container_changes(apt, name):
    apt.plan = PLAN.replace(b"git", name)
    with pytest.raises(local_install.InstallError, match="Container"):
        update.upgrade_packages()
    assert len(apt.calls) == 3 and apt.calls[-1][-1] == "-k"


@pytest.mark.parametrize("plan", [b"", PLAN + b"Remv x", PLAN.replace(b"1 upgraded", b"2 upgraded")])
def test_uncertain_apt_preview_is_refused(plan):
    with pytest.raises(local_install.InstallError):
        update._check_plan(plan.decode())


def test_stage0_and_missing_terminal_block_packages(apt, monkeypatch):
    monkeypatch.setattr(os, "isatty", lambda fd: False)
    with pytest.raises(local_install.InstallError):
        update.upgrade_packages()
    monkeypatch.setattr(execution_boundary, "require_effects_allowed", Mock(side_effect=execution_boundary.Stage0Denied))
    for action in (update.launch_command, update.upgrade_packages):
        with pytest.raises(execution_boundary.Stage0Denied):
            action()
    assert not apt.calls
