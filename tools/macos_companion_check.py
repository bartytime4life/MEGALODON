"""One operator-requested Mac version check, separate from the read-only HUD.

Trust is limited to the operator's native Homebrew installation. A zero exit
reports only that the version command returned, never sensor or service health.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import re
import stat
import struct
import subprocess
import sys
import tempfile

from megalodon.execution_boundary import require_effects_allowed


# Formula, linked executable, single literal option. Never execute the Lynis script.
TOOLS = {
    "tshark": ("wireshark", "tshark", "--version"),
    "zeek": ("zeek", "zeek", "--version"),
    "suricata": ("suricata", "suricata", "-V"),
    "yara": ("yara", "yara", "--version"),
    "clamav": ("clamav", "clamscan", "--version"),
    "aide": ("aide", "aide", "--version"),
    "lynis": ("lynis", "lynis", None),
}
NATIVE = {"arm64": (Path("/opt/homebrew"), 0x0100000C),
          "x86_64": (Path("/usr/local"), 0x01000007)}


def _profile() -> tuple[Path, int]:
    require_effects_allowed()
    if sys.platform != "darwin" or os.getuid() == 0 or os.getuid() != os.geteuid():
        raise ValueError("ordinary Mac account required")
    return NATIVE[os.uname().machine]


def _directory(path: Path, *, shared: bool = False) -> None:
    # Homebrew's bin and Cellar may be writable by the macOS admin group.
    meta = path.lstat()
    mask = 0o002 if shared and meta.st_gid == 80 else 0o022
    if (not stat.S_ISDIR(meta.st_mode) or meta.st_uid not in (0, os.getuid())
            or meta.st_mode & mask):
        raise ValueError("unexpected directory")


def _binary(prefix: Path, cpu: int, formula: str, name: str) -> Path:
    link = prefix / "bin" / name
    # Derive a single version component, never follow a link to another prefix.
    match = re.fullmatch(rf"\.\./Cellar/{formula}/([0-9][A-Za-z0-9._-]{{0,63}})/bin/{name}",
                         os.readlink(link))
    if not match:
        raise ValueError("unexpected Homebrew link")
    base = prefix / "Cellar"
    _directory(base, shared=True)
    for component in (formula, match[1], "bin"):
        base /= component
        _directory(base)
    path = base / name
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid not in (0, os.getuid())
            or info.st_nlink != 1 or info.st_mode & 0o6022 or not info.st_mode & 0o111):
        raise ValueError("unexpected executable")
    # Only a thin native 64-bit Mach-O executable, never a script or interpreter.
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb", buffering=0) as stream:
        if (not os.path.samestat(info, os.fstat(stream.fileno()))
                or struct.unpack("<II4xI", stream.read(16)) != (0xFEEDFACF, cpu, 2)):
            raise ValueError("unexpected executable header")
    return path


def _present(path: Path) -> bool:
    try:
        info = path.lstat()
    except FileNotFoundError:
        return False
    return stat.S_ISREG(info.st_mode) and info.st_size > 0


def _check(key: str) -> str:
    prefix, cpu = _profile()
    formula, name, flag = TOOLS[key]
    try:
        _directory(prefix.parent)
        _directory(prefix, shared=True)
        _directory(prefix / "bin", shared=True)
        (prefix / "bin" / name).lstat()
    except FileNotFoundError:
        return "missing"
    except (OSError, ValueError):
        return "unverified"
    if flag is None:
        return "unverified"
    try:
        path = _binary(prefix, cpu, formula, name)
        with tempfile.TemporaryDirectory(prefix="megalodon-check-") as work:
            result = subprocess.run(
                [str(path), flag], cwd=work, timeout=4, check=False,
                env={"HOME": work, "TMPDIR": work, "PATH": "/usr/bin:/bin", "LANG": "C"},
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
        if result.returncode:
            return "unverified"
        # Default locations only. No configuration, signature or baseline is opened.
        if key == "clamav":
            db = prefix / "var/lib/clamav"
            if not all(any(_present(db / f"{stem}.{suffix}") for suffix in ("cvd", "cld"))
                       for stem in ("main", "daily")):
                return "setup_needed"
        if key == "aide" and not all(_present(prefix / "etc" / file) for file in ("aide.conf", "aide.db")):
            return "setup_needed"
        return "responded"
    except (OSError, ValueError, subprocess.TimeoutExpired, struct.error):
        return "unverified"


def main() -> int:
    if len(sys.argv) != 1:
        return 2
    try:
        _profile()
        with ThreadPoolExecutor(max_workers=7) as pool:
            states = dict(zip(TOOLS, pool.map(_check, TOOLS), strict=True))
    except (KeyError, OSError, ValueError, RuntimeError):
        return 2
    print(json.dumps(states, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
