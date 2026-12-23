"""Explicit local maintenance only. No browser inputs, credentials or shell."""

from __future__ import annotations

import os
from pathlib import Path
import platform
import re
import subprocess
import sys

from . import execution_boundary, local_install

_TERMINAL = "/usr/bin/gnome-terminal"
_APT = "/usr/bin/apt-get"
_SUDO = "/usr/bin/sudo"
_UPGRADE = ("--no-remove", "upgrade")
_PROTECTED = ("docker", "containerd", "runc", "moby", "open-webui", "openwebui", "podman")


def is_ubuntu() -> bool:
    execution_boundary.require_effects_allowed()
    try:
        return sys.platform == "linux" and platform.freedesktop_os_release().get("ID") == "ubuntu"
    except OSError:
        return False


def launch_command(*, app_only: bool = False) -> list[str] | None:
    """Offer only the current managed installation, never a PATH lookup."""
    execution_boundary.require_effects_allowed()
    if (os.environ.get("MEGALODON_INSTALL_MODE") != "desktop"
            or not is_ubuntu() or not os.access(_TERMINAL, os.X_OK)):
        return None
    try:
        paths = local_install.install_paths()
        if (not Path(__file__).resolve().is_relative_to((paths.current / "venv").resolve())
                or local_install.status(paths)[0] != 0):
            return None
    except (local_install.InstallError, OSError, RuntimeError):
        return None
    action = "update" if app_only else "ubuntu"
    return [_TERMINAL, "--", str(paths.manager_launcher), "maintenance", action, "--from-menu"]


def _check_plan(plan: str) -> None:
    """Treat an incomplete simulation or a container change as a stop."""
    if len(plan) > 2_000_000:
        raise local_install.InstallError("APT preview exceeds the review limit.")
    summary = re.findall(r"^(\d{1,7}) upgraded, 0 newly installed, 0 to remove and \d+ not upgraded\.$", plan, re.M)
    changes = re.findall(r"^(Inst|Conf|Remv|Purg) (\S+)", plan, re.M)
    if (len(summary) != 1 or int(summary[0]) != sum(action == "Inst" for action, _ in changes)
            or "not fully installed or removed" in plan
            or any(action not in {"Inst", "Conf"} for action, _ in changes)):
        raise local_install.InstallError("Could not verify the APT preview. No upgrade started.")
    if any(name.startswith(_PROTECTED) for _, name in changes):
        raise local_install.InstallError("Container or Open WebUI package in the APT plan. Use app-only mode.")


def upgrade_packages() -> None:
    execution_boundary.require_effects_allowed()
    local_install._require_supported_user()
    if (not is_ubuntu() or not sys.stdin.isatty() or not sys.stdout.isatty()
            or os.getuid() != os.geteuid() or not os.isatty(2)):
        raise local_install.InstallError("Ubuntu maintenance needs your ordinary interactive terminal.")
    # Keep the controlling terminal for sudo and APT. Never pipe a password
    # or assume yes. The actual package list must still be reviewed in APT.
    env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C", "TERM": "xterm"}
    try:
        for arguments in (("update", "--error-on=any"), _UPGRADE, ("check",)):
            if arguments == _UPGRADE:
                execution_boundary.require_effects_allowed()
                preview = subprocess.run([_APT, "--simulate", *arguments], cwd="/", env=env,
                                         stdout=subprocess.PIPE, check=False)
                if preview.returncode:
                    raise local_install.InstallError("APT preview failed. No upgrade started.")
                _check_plan(preview.stdout.decode("utf-8", "replace"))
                print("Review APT's final list. Cancel if it includes containers or Open WebUI.", flush=True)
            print("  sudo apt-get", *arguments, flush=True)
            execution_boundary.require_effects_allowed()
            result = subprocess.run([_SUDO, "--", _APT, *arguments], cwd="/", env=env, check=False)
            if result.returncode:
                raise local_install.InstallError("APT stopped. Review package status before trying again.")
    finally:
        # End this terminal's cached sudo authorization before the user-level build.
        execution_boundary.require_effects_allowed()
        if subprocess.run([_SUDO, "-k"], cwd="/", env=env, check=False).returncode:
            raise local_install.InstallError("Could not expire sudo authorization. Close this terminal.")
