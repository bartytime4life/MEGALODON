"""Explicit, path-free macOS evaluation readiness. No tool is executed."""
from __future__ import annotations

import json
import os
import platform
import re
import sqlite3
import stat
import sys
from threading import Lock
from time import monotonic

from .execution_boundary import require_effects_allowed

SCHEMA = "macos-evaluation-readiness-v1"
# Fixed system locations only, including both common Homebrew prefixes.
# A match is not an installation, version, trust, arch, or health assertion.
PREFIXES = ("/opt/homebrew/bin", "/usr/local/bin")
TOOLS = (
    ("homebrew", "brew", (), ()),
    # Any qualified interpreter (3.15, 3.14, 3.13, 3.12 or 3.11) at its python.org or Homebrew location.
    ("python", None, tuple(
        path for minor in ("3.15", "3.14", "3.13", "3.12", "3.11") for path in (
            f"/Library/Frameworks/Python.framework/Versions/{minor}/bin/python{minor}",
            f"/opt/homebrew/opt/python@{minor}/bin/python{minor}",
            f"/usr/local/opt/python@{minor}/bin/python{minor}",
            f"/opt/homebrew/bin/python{minor}",
            f"/usr/local/bin/python{minor}",
        )), ()),
    ("git", "git", ("/usr/bin/git",), ()),
    ("developer-tools", None, (), ("/Library/Developer/CommandLineTools", "/Applications/Xcode.app")),
    ("wireshark", None, (), ("/Applications/Wireshark.app",)),
    ("tshark", "tshark", ("/Applications/Wireshark.app/Contents/MacOS/tshark",), ()),
    ("ollama", "ollama", ("/Applications/Ollama.app/Contents/Resources/ollama",), ("/Applications/Ollama.app",)),
    ("zeek", "zeek", (), ()),
    ("suricata", "suricata", (), ()),
    ("clamav", "clamscan", (), ()),
    ("osquery", "osqueryi", ("/opt/osquery/bin/osqueryi",), ()),
    ("nmap", "nmap", (), ()),
    ("lynis", "lynis", (), ()),
    ("aide", "aide", (), ()),
    ("yara", "yara", (), ()),
    ("lulu", None, (), ("/Applications/LuLu.app",)),
    ("knockknock", None, (), ("/Applications/KnockKnock.app",)),
    ("blockblock", None, (), ("/Library/Objective-See/BlockBlock/BlockBlock.app",)),
)
TOOL_IDS = tuple(row[0] for row in TOOLS)
STATUSES = {"found", "not_seen", "unknown"}
VERSION = re.compile(r"[0-9]{1,3}(?:\.[0-9]{1,4}){1,3}\Z")
MAX_BYTES = 4096
CACHE_SECONDS = 5


class MacCheckBusy(Exception):
    pass


def _version(value: str) -> str:
    return value if isinstance(value, str) and VERSION.fullmatch(value) else "unknown"


def _presence(executable: str | None, files: tuple[str, ...], bundles: tuple[str, ...]) -> str:
    candidates = [(path, False) for path in files] + [(path, True) for path in bundles]
    if executable is not None:
        candidates.extend((f"{prefix}/{executable}", False) for prefix in PREFIXES)
    incomplete = False
    for candidate, bundle in candidates:
        try:
            info = os.stat(candidate)
        except (FileNotFoundError, NotADirectoryError):
            continue
        except OSError:
            incomplete = True
            continue
        if bundle and stat.S_ISDIR(info.st_mode):
            return "found"
        if not bundle and stat.S_ISREG(info.st_mode) and info.st_mode & 0o111:
            return "found"
    return "unknown" if incomplete else "not_seen"


def report() -> dict:
    require_effects_allowed()
    if sys.platform != "darwin":
        raise ValueError("macOS evaluation readiness is unavailable")
    # mac_ver uses the system version plist; no commands, no hardware serial,
    # no usernames, directory listing, process table, network or permission probe.
    release = _version(platform.mac_ver()[0])
    machine = platform.machine()
    arch = machine if machine in {"arm64", "x86_64"} else "unknown"
    return {
        "schema": SCHEMA,
        "macos_version": release,
        "process_arch": arch,
        "python_version": _version(platform.python_version()),
        "sqlite_version": _version(sqlite3.sqlite_version),
        "tools": [{"id": name, "presence": _presence(executable, files, bundles)}
                  for name, executable, files, bundles in TOOLS],
    }


class MacOSChecks:
    """Per-server single-flight, short-cache metadata-only check."""
    def __init__(self) -> None:
        self._lock = Lock()
        self._cached: bytes | None = None
        self._expires = 0.0

    def snapshot(self) -> bytes:
        require_effects_allowed()
        if sys.platform != "darwin":
            raise ValueError("macOS evaluation readiness is unavailable")
        if not self._lock.acquire(blocking=False):
            raise MacCheckBusy
        try:
            if self._cached is not None and monotonic() < self._expires:
                return self._cached
            payload = json.dumps(report(), sort_keys=True, separators=(",", ":")).encode("ascii")
            if len(payload) > MAX_BYTES:
                raise ValueError("Mac readiness response exceeds limit")
            self._cached = payload
            self._expires = monotonic() + CACHE_SECONDS
            return payload
        finally:
            self._lock.release()
