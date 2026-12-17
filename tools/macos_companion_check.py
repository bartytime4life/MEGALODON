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
import signal
import stat
import struct
import subprocess
import sys
import tempfile
import time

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


class _Session:
    """A single opt-in invocation. Each worker owns one row and at most one child."""

    def __init__(self):
        self.parent = os.getppid()
        self.cancelled = False
        self.rows = {key: dict(elapsed_ms=None, cpu_ms=None, peak_bytes=None) for key in TOOLS}

    def cancel(self, *_):
        self.cancelled = True

    def stopped(self):
        return self.cancelled or self.parent <= 1 or os.getppid() != self.parent

    def measure(self, key, child, start):
        # Do not poll through Popen first; wait4 must reap this exact process
        # to attribute usage without counting sibling checks or the dashboard.
        while not self.stopped():
            try:
                pid, status, usage = os.wait4(child.pid, os.WNOHANG)
            except ChildProcessError:
                # No longer our waitable child. Never signal an unowned PID.
                child.wait()
                return False
            except OSError:
                break
            elapsed = (time.monotonic_ns() - start) // 1_000_000
            if pid == child.pid:
                child.returncode = os.waitstatus_to_exitcode(status)
                cpu = usage.ru_utime + usage.ru_stime
                # macOS reports ru_maxrss in bytes, unlike Linux.
                self.rows[key].update(elapsed_ms=elapsed if elapsed >= 0 else None,
                                      cpu_ms=round(cpu * 1000) if cpu >= 0 else None,
                                      peak_bytes=usage.ru_maxrss if usage.ru_maxrss >= 0 else None)
                return child.returncode == 0 and elapsed < 4000
            if elapsed >= 4000:
                break
            time.sleep(0.005)
        try:
            child.kill()
        finally:
            child.wait()
        return False


def _check(key: str, session: _Session | None = None) -> str:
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
            options = dict(cwd=work, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL,
                           env={"HOME": work, "TMPDIR": work, "PATH": "/usr/bin:/bin", "LANG": "C"})
            if session is None:
                if subprocess.run([str(path), flag], timeout=4, check=False, **options).returncode:
                    return "unverified"
            else:
                if session.stopped():
                    return "unverified"
                start = time.monotonic_ns()
                child = subprocess.Popen([str(path), flag], **options)
                if not session.measure(key, child, start):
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
    if not sys.argv or sys.argv[1:] not in ([], ["--session"]):
        return 2
    handlers = {}
    try:
        _profile()
        session = _Session() if len(sys.argv) == 2 else None
        if session:
            for sig in (signal.SIGTERM, signal.SIGINT):
                handlers[sig] = signal.signal(sig, session.cancel)
        with ThreadPoolExecutor(max_workers=7) as pool:
            states = dict(zip(TOOLS, pool.map(lambda key: _check(key, session), TOOLS), strict=True))
        if session:
            for key, status in states.items():
                session.rows[key]["status"] = status
            states = {"schema": 1, "tools": session.rows}
        data = json.dumps(states, separators=(",", ":")) + "\n"
        if len(data) > 4096 or (session and session.stopped()):
            return 2
        sys.stdout.write(data)
        return 0
    except (KeyError, OSError, ValueError, RuntimeError):
        return 2
    finally:
        for sig, previous in handlers.items():
            signal.signal(sig, previous)


if __name__ == "__main__":
    raise SystemExit(main())
