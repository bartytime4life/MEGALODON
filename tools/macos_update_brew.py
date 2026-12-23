"""Native Mac updater only. The caller obtains consent before both public operations."""
from __future__ import annotations

import os
from pathlib import Path
import re
import selectors
import stat
import subprocess
import time

from megalodon.execution_boundary import require_effects_allowed
from tools.macos_companion_check import _directory, _profile

# Wireshark is the formula supplying TShark. Never target the desktop cask.
FORMULAE = ("clamav", "aide", "yara", "lynis", "zeek", "suricata", "wireshark", "sqlite", "git")
_INSTALLED = ("list", "--formula", "--full-name")
_OUTDATED = ("outdated", "--formula", "--quiet")
_PINNED = ("list", "--pinned")


def _brew() -> Path:
    require_effects_allowed()
    try:
        prefix, _ = _profile()
    except KeyError as exc:
        raise ValueError("unsupported Mac architecture") from exc
    _directory(prefix.parent)
    _directory(prefix, shared=True)
    _directory(prefix / "bin", shared=True)
    brew = prefix / "bin/brew"
    binary = brew
    if brew.is_symlink():
        binary = prefix / "Homebrew/bin/brew"
        if prefix != Path("/usr/local") or os.readlink(brew) not in ("../Homebrew/bin/brew", str(binary)):
            raise ValueError("unexpected Homebrew link")
        _directory(binary.parent.parent, shared=True)
        _directory(binary.parent, shared=True)
    info = binary.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid not in (0, os.getuid())
            or info.st_mode & 0o6022 or not os.access(binary, os.X_OK)):
        raise ValueError("unexpected Homebrew executable")
    return brew


def _names(process) -> set[str]:
    data = bytearray()
    deadline = time.monotonic() + 90
    with selectors.DefaultSelector() as selector:
        selector.register(process.stdout, selectors.EVENT_READ)
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not selector.select(remaining):
                raise ValueError("Homebrew inventory timed out")
            chunk = os.read(process.stdout.fileno(), 4096)
            if not chunk:
                break
            data.extend(chunk)
            if len(data) > 262144:
                raise ValueError("Homebrew inventory too large")
    if process.wait(timeout=max(0, deadline - time.monotonic())):
        raise ValueError("Homebrew inventory failed")
    rows = data.decode("ascii").splitlines()
    if any(not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_@.+/-]{0,255}", row) for row in rows):
        raise ValueError("unexpected Homebrew inventory")
    return {row.removeprefix("homebrew/core/") for row in rows}


def _run(args: tuple[str, ...]) -> set[str]:
    executable = _brew()
    import pwd
    owner = pwd.getpwuid(os.getuid())
    env = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "HOME": owner.pw_dir, "USER": owner.pw_name,
           "LANG": "en_US.UTF-8", "GIT_TERMINAL_PROMPT": "0", "NONINTERACTIVE": "1",
           "HOMEBREW_NO_ANALYTICS": "1", "HOMEBREW_NO_AUTO_UPDATE": "1",
           "HOMEBREW_NO_INSTALL_CLEANUP": "1", "HOMEBREW_NO_INSTALLED_DEPENDENTS_CHECK": "1"}
    inventory = args in (_INSTALLED, _OUTDATED, _PINNED)
    if not inventory and args != ("update",) and not (
            args[:2] == ("upgrade", "--formula") and args[2:] and all(n in FORMULAE for n in args[2:])):
        raise ValueError("unsupported Homebrew command")
    require_effects_allowed()
    with subprocess.Popen([str(executable), *args], env=env, cwd="/", stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE if inventory else subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL) as process:
        try:
            if inventory:
                return _names(process)
            if process.wait(timeout=1800):
                raise ValueError("Homebrew operation failed")
            return set()
        finally:
            if process.poll() is None:
                process.kill()


def _plan() -> tuple[str, ...]:
    candidates = (_run(_INSTALLED) & _run(_OUTDATED)) - _run(_PINNED)
    return tuple(name for name in FORMULAE if name in candidates)


def discover() -> tuple[str, ...]:
    """Refresh Homebrew after opt-in. Return only installed, outdated, unpinned names."""
    require_effects_allowed()
    _run(("update",))
    return _plan()


def upgrade(expected: tuple[str, ...]) -> None:
    """Rebuild the entire approved list from constants before issuing any upgrade."""
    require_effects_allowed()
    if type(expected) is not tuple or not expected or any(type(name) is not str for name in expected):
        raise ValueError("missing Homebrew approval")
    current = _plan()
    if current != expected:
        raise ValueError("Homebrew plan changed")
    _run(("upgrade", "--formula", *current))
    if not set(current) <= _run(_INSTALLED) or set(current) & _run(_OUTDATED):
        raise ValueError("Homebrew upgrade unverified")
