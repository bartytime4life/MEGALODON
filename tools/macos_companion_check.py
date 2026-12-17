"""Mac version checks and explicit private verification, separate from the read-only HUD.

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


# Private setup is independent of the two Homebrew defaults. No host config,
# scan target, database location or action may be supplied by the caller.
WATCHED = ("tools/macos_companion_check.py", "tools/macos_evaluation_open.py",
           "megalodon/cli.py", "megalodon/dashboard_macos.py")
AIDE_CONFIG = b"""root_prefix = files
database_in = file:baseline.db
database_out = file:baseline.db
database_attrs = sha256
report_level = summary
/ f s+sha256
"""
# Use complete signed CVDs, so offline sigtool verification is reproducible.
FRESH_CONFIG = b"""DatabaseMirror database.clamav.net
MaxAttempts 1
ConnectTimeout 20
ReceiveTimeout 90
TestDatabases yes
ScriptedUpdates no
Bytecode no
"""


def _regular(path: Path, limit: int) -> None:
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1
            or info.st_mode & 0o022 or not 0 < info.st_size <= limit):
        raise ValueError("unsafe local file")


def _private_dir(path: Path, create: bool) -> None:
    if create:
        path.mkdir(mode=0o700, exist_ok=True)
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError("private directory required")


def _private_present(root: Path, key: str) -> bool:
    try:
        state = root / ".macos-support"
        _private_dir(state, False)
        if key == "aide":
            _regular(state / "baseline.db", 65536)
        elif key == "clamav":
            _private_dir(state / "clamav", False)
            for name in ("main.cvd", "daily.cvd"):
                _regular(state / "clamav" / name, 256 << 20)
        else:
            return False
        return True
    except (OSError, ValueError):
        return False


def _invoke(session, work, args, timeout):
    require_effects_allowed()
    if session.stopped():
        raise ValueError("cancelled")
    env = {"HOME": str(work), "TMPDIR": str(work), "PATH": "/usr/bin:/bin", "LANG": "C"}
    deadline = time.monotonic() + timeout
    with subprocess.Popen(args, cwd=work, env=env, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as child:
        try:
            output = bytearray()
            fd = child.stdout.fileno()
            os.set_blocking(fd, False)
            while not session.stopped() and time.monotonic() < deadline:
                try:
                    part = os.read(fd, 16385 - len(output))
                except BlockingIOError:
                    part = None
                if part:
                    output.extend(part)
                    if len(output) > 16384:
                        raise ValueError("unexpected tool output")
                elif part == b"" and child.poll() is not None:
                    return child.returncode, bytes(output)
                else:
                    time.sleep(0.04)
            raise ValueError("cancelled or timed out")
        finally:
            if child.poll() is None:
                child.kill()
                child.wait()


def _count(output, label):
    values = [line.strip()[len(label):].strip() for line in output.splitlines()
              if line.strip().startswith(label)]
    if len(values) == 1 and re.fullmatch(rb"[0-9]{1,10}", values[0]):
        return int(values[0])
    return -1


def _daily_current(info: bytes) -> bool:
    from datetime import datetime
    times = [line[12:] for line in info.splitlines() if line.startswith(b"Build time: ")]
    if len(times) != 1:
        return False
    try:
        stamp = datetime.strptime(times[0].decode("ascii"), "%d %b %Y %H:%M %z")
        return 0 <= time.time() - stamp.timestamp() <= 3 * 86400
    except (ValueError, OverflowError, OSError):
        return False


def _aide(session, root, work, binary, prepare):
    files = work / "files"
    files.mkdir(mode=0o700)
    for name in WATCHED:
        source = root / name
        _directory(source.parent)
        _regular(source, 1 << 20)
        (files / source.name).write_bytes(source.read_bytes())
    (work / "aide.conf").write_bytes(AIDE_CONFIG)
    baseline = root / ".macos-support/baseline.db"
    local = work / "baseline.db"
    command = [str(binary), "-c", "aide.conf", "--no-color", "--no-progress", "--workers=1"]
    if _invoke(session, work, command + ["--config-check"], 5)[0]:
        return "verification_failed"
    try:
        _regular(baseline, 65536)
    except FileNotFoundError:
        if not prepare:
            return "setup_needed"
        if _invoke(session, work, command + ["--init"], 8)[0]:
            return "verification_failed"
        _regular(local, 65536)
        new = True
    else:
        local.write_bytes(baseline.read_bytes())
        new = False

    def matches(code, output):
        return code == 0 and _count(output, b"Number of entries:") == len(WATCHED)

    first = _invoke(session, work, command + ["--check"], 8)
    if not matches(*first):
        return "baseline_changed" if not new and first[0] in range(1, 8) else "verification_failed"
    # Only a disposable copy changes. Flip one byte without changing length.
    sample = files / Path(WATCHED[0]).name
    original = sample.read_bytes()
    sample.write_bytes(bytes([original[0] ^ 1]) + original[1:])
    code, report = _invoke(session, work, command + ["--check"], 8)
    if code != 4 or _count(report, b"Changed entries:") != 1:
        return "verification_failed"
    sample.write_bytes(original)
    if not matches(*_invoke(session, work, command + ["--check"], 8)) or session.stopped():
        return "verification_failed"
    if new:
        os.link(local, baseline)  # Atomic creation only. Never refresh a changed baseline.
    return "private_verified"


def _check_cvd_directory(db):
    for path in db.iterdir():
        if not re.fullmatch(r"(?:main|daily)(?:\.cvd|-[0-9]{1,10}\.cvd\.sign)|freshclam\.dat", path.name):
            raise ValueError("unexpected private database entry")
        _regular(path, 256 << 20)


def _clamav(session, root, work, prefix, cpu, prepare):
    db = root / ".macos-support/clamav"
    if not prepare and not _private_present(root, "clamav"):
        return "setup_needed"
    _private_dir(db, prepare)
    _check_cvd_directory(db)
    scanner = _binary(prefix, cpu, "clamav", "clamscan")
    sigtool = _binary(prefix, cpu, "clamav", "sigtool")
    if prepare:
        updater = _binary(prefix, cpu, "clamav", "freshclam")
        config = work / "freshclam.conf"
        config.write_bytes(FRESH_CONFIG)
        if _invoke(session, work, [str(updater), "--quiet", f"--config-file={config}",
                                   f"--datadir={db}"], 200)[0]:
            return "verification_failed"
        _check_cvd_directory(db)
    for name in ("main.cvd", "daily.cvd"):
        _regular(db / name, 256 << 20)
        code, info = _invoke(session, work, [str(sigtool), "--info", str(db / name)], 12)
        if (code or [line for line in info.splitlines() if line.startswith(b"Verification ")] != [b"Verification OK."]
                or (name == "daily.cvd" and not _daily_current(info))):
            return "verification_failed"
    (work / "ordinary.txt").write_bytes(b"MEGALODON ordinary readiness file.\n")
    code, output = _invoke(session, work, [
        str(scanner), f"--database={db}", "--official-db-only=yes", "--bytecode=no",
        "--fail-if-cvd-older-than=3", "--follow-dir-symlinks=0", "--follow-file-symlinks=0",
        f"--tempdir={work}", "--", "ordinary.txt"], 55)
    if (code or _count(output, b"Known viruses:") <= 0 or _count(output, b"Scanned files:") != 1
            or _count(output, b"Infected files:") != 0 or b"Total errors:" in output):
        return "verification_failed"
    return "private_verified"


def _verify_private(root, session, states, prepare):
    import fcntl
    prefix, cpu = _profile()
    targets = [k for k in ("aide", "clamav") if states[k] in ("responded", "setup_needed", "private_present")]
    if not targets or session.stopped():
        return
    _directory(root)
    if root.resolve() != root or root.stat().st_uid != os.getuid():
        raise ValueError("use private checkout")
    state = root / ".macos-support"
    try:
        _private_dir(state, prepare)
    except FileNotFoundError:
        for key in targets:
            states[key] = "setup_needed"
        return
    fd = os.open(state, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        for key in targets:
            if session.stopped():
                return
            try:
                with tempfile.TemporaryDirectory(dir=state, prefix="check-") as tmp:
                    if key == "aide":
                        states[key] = _aide(session, root, Path(tmp), _binary(prefix, cpu, "aide", "aide"), prepare)
                    else:
                        states[key] = _clamav(session, root, Path(tmp), prefix, cpu, prepare)
            except (OSError, ValueError, struct.error, subprocess.SubprocessError):
                states[key] = "verification_failed"
    finally:
        os.close(fd)


def main() -> int:
    if not sys.argv or sys.argv[1:] not in ([], ["--session"], ["--prepare-private"], ["--verify-private"]):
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
            if session.stopped():
                return 2
            root = Path(__file__).absolute().parent.parent
            if sys.argv[1] != "--session":
                _verify_private(root, session, states, sys.argv[1] == "--prepare-private")
            else:
                for key in ("aide", "clamav"):
                    if states[key] in ("responded", "setup_needed") and _private_present(root, key):
                        states[key] = "private_present"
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
