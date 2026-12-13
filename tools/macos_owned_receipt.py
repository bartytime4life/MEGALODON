"""Owned-Mac M1 receipt: the hosted M1 sample checks, once per qualified Python.

Run from a clean reviewed checkout on your own Mac, as an ordinary user:

    python3 -I -B tools/macos_owned_receipt.py [--python /absolute/python3.X ...]

Without --python it looks for each qualified minor version (3.11 to 3.15) at
the fixed python.org and Homebrew locations, then on PATH. Each interpreter
found gets a fresh private virtual environment outside the checkout with only
the core package, built from a `git archive` copy of the exact commit, then runs the built-in sample (13 events), the demo-threat
sample (149 events), the bounded examples/events.jsonl replay (3 events) and a
read-only dashboard store read of all 165 events. Nothing is installed
outside those temporary environments, and they are removed afterwards.

The receipt names the checkout commit and tree, macOS version, Mac model and
architecture, and each interpreter's version, source and architecture. It
records no host name, user name or home directory, and no event content. It
is evidence for one owned Mac, not platform acceptance or a catalog change.
"""
from __future__ import annotations

import argparse
import json
import os
import platform
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time


def _load_setup():
    # Isolated Python leaves this script's folder off sys.path. Share the guided setup checks.
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "megalodon_source_evaluation_setup", Path(__file__).resolve().parent / "source_evaluation_setup.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


_setup = _load_setup()
clean_environment = _setup._environment

CHECKOUT = Path(__file__).resolve().parent.parent
SCHEMA = "megalodon.macos-owned-m1-receipt/v1"
QUALIFIED = ((3, 11), (3, 12), (3, 13), (3, 14), (3, 15))
CASES = (
    ("sample-13", "sample", ("--max-events", "14"), 13),
    ("demo-threat-149", "sample", ("--demo-threat", "--max-events", "150"), 149),
    ("jsonl-replay-3", "jsonl", ("--input", "{replay}", "--max-events", "4"), 3),
)
NOT_RUN = ("guided setup launcher", "dashboard listener and browser", "storage negative controls",
           "offline adapters", "capture", "firewall backend", "operator privacy review")
# Run by each candidate interpreter; reports only its own identity.
PROBE = r"""
import ctypes, errno, json, platform, sqlite3, sys, venv
translated = None
if sys.platform == "darwin":
    libc = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
    value = ctypes.c_int(0)
    size = ctypes.c_size_t(ctypes.sizeof(value))
    if libc.sysctlbyname(b"sysctl.proc_translated", ctypes.byref(value), ctypes.byref(size), None, 0) == 0:
        if size.value == ctypes.sizeof(value) and value.value in (0, 1):
            translated = bool(value.value)
    elif ctypes.get_errno() == errno.ENOENT:
        translated = False
print(json.dumps({"implementation": platform.python_implementation(), "platform": sys.platform,
                  "version": platform.python_version(), "minor": list(sys.version_info[:2]),
                  "machine": platform.machine(), "translated": translated}))
"""
READER = ("import json; from pathlib import Path; "
          "from megalodon.dashboard_traffic import TrafficDashboardStore; "
          "r = TrafficDashboardStore(Path('data/megalodon.db').resolve()); "
          "print(json.dumps(r.summary())); r.close()")


def default_candidates() -> list[str]:
    """The readiness view's fixed locations, newest minor first, then PATH."""
    sys.path.insert(0, str(CHECKOUT))
    try:
        from megalodon.macos_readiness import TOOLS
    finally:
        sys.path.remove(str(CHECKOUT))
    fixed = next(files for name, _, files, _ in TOOLS if name == "python")
    on_path = [shutil.which(f"python{major}.{minor}") for major, minor in reversed(QUALIFIED)]
    return [*fixed, *(path for path in on_path if path)]


def source_kind(executable: str) -> str:
    real = os.path.realpath(executable)
    if real.startswith("/Library/Frameworks/Python.framework/"):
        return "python.org"
    if real.startswith(("/opt/homebrew/", "/usr/local/Cellar/", "/usr/local/opt/")):
        return "homebrew"
    return "other"


def redact(path: str, home: str) -> str:
    home = home.rstrip("/")
    if home and (path == home or path.startswith(home + "/")):
        return "~" + path[len(home):]
    return path


def probe(executable: str) -> dict | None:
    if not os.path.isabs(executable) or not os.access(executable, os.X_OK):
        return None
    try:
        completed = subprocess.run([executable, "-I", "-B", "-c", PROBE], capture_output=True,
                                   text=True, timeout=30, check=False, stdin=subprocess.DEVNULL)
        found = json.loads(completed.stdout) if completed.returncode == 0 else None
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return None
    return found if isinstance(found, dict) else None


def select(candidates: list[str], probe_fn=probe) -> dict[tuple[int, int], tuple[str, dict]]:
    """First CPython found for each qualified minor, by resolved path."""
    chosen: dict[tuple[int, int], tuple[str, dict]] = {}
    seen: set[str] = set()
    for candidate in candidates:
        real = os.path.realpath(candidate)
        if real in seen:
            continue
        seen.add(real)
        found = probe_fn(candidate)
        if not found or found.get("implementation") != "CPython":
            continue
        minor = tuple(found.get("minor", ()))
        if minor in QUALIFIED and minor not in chosen:
            chosen[minor] = (candidate, found)
    return chosen


def _diagnostic(stderr: str) -> str:
    last = (stderr.strip().splitlines() or ["none"])[-1]
    return last if re.fullmatch(r"[A-Za-z_.]+: [A-Z_]+(?::[A-Z_]+)?", last) else "unclassified"


def _step(command: list[str], cwd: Path, timeout: int) -> subprocess.CompletedProcess | None:
    try:
        # No PIP_* or PYTHON* settings and no pip configuration file reach any step.
        return subprocess.run(command, cwd=cwd, capture_output=True, text=True, timeout=timeout,
                              check=False, stdin=subprocess.DEVNULL, env=clean_environment())
    except subprocess.TimeoutExpired:
        return None


def run_row(executable: str, workspace: Path, source: Path) -> list[dict]:
    """Fresh venv with the core package, then the M1 sample cases and store read."""
    results: list[dict] = []
    environment = workspace / "venv"
    python = str(environment / "bin" / "python")
    for name, command, timeout in (
        ("create-environment", [executable, "-I", "-m", "venv", str(environment)], 120),
        ("install-core", [python, "-I", "-m", "pip", "install", "--no-input", "--disable-pip-version-check",
                          "--no-deps", "--quiet", str(source)], 300),
        ("dependency-check", [python, "-I", "-m", "pip", "check", "--disable-pip-version-check"], 60),
    ):
        completed = _step(command, workspace, timeout)
        if completed is None or completed.returncode != 0:
            results.append({"case": name, "status": "timeout" if completed is None else "failed"})
            return results
        results.append({"case": name, "status": "passed"})
    work = workspace / "work"
    work.mkdir(mode=0o700)
    replay = str(source / "examples" / "events.jsonl")
    for name, kind, template, expected in CASES:
        options = tuple(option.format(replay=replay) for option in template)
        started = time.monotonic()
        completed = _step([python, "-I", "-m", "megalodon", "run", "--source", kind, *options], work, 120)
        row = {"case": name, "seconds": round(time.monotonic() - started, 2)}
        if completed is None:
            results.append({**row, "status": "timeout"})
            return results
        if completed.returncode != 0:
            results.append({**row, "status": "failed", "exit_code": completed.returncode,
                            "diagnostic": _diagnostic(completed.stderr)})
            return results
        try:
            receipt = json.loads(completed.stdout)
        except ValueError:
            receipt = None
        if not (isinstance(receipt, dict) and receipt.get("source") == kind
                and receipt.get("status") == "completed"
                and receipt.get("termination_reason") == "source_exhausted"
                and receipt.get("processed") == expected):
            results.append({**row, "status": "unexpected_receipt"})
            return results
        results.append({**row, "status": "passed", "processed": expected})
    expected_events = sum(expected for *_, expected in CASES)
    completed = _step([python, "-I", "-c", READER], work, 60)
    try:
        summary = json.loads(completed.stdout) if completed is not None and completed.returncode == 0 else None
    except ValueError:
        summary = None
    if isinstance(summary, dict) and summary.get("events") == expected_events:
        results.append({"case": "dashboard-store-read", "status": "passed", "processed": expected_events})
    else:
        results.append({"case": "dashboard-store-read", "status": "timeout" if completed is None else "failed",
                        **({"diagnostic": _diagnostic(completed.stderr)} if completed is not None else {})})
    return results


def _command_output(command: list[str]) -> str:
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=10, check=False)
        if result.returncode == 0 and result.stdout.strip():
            return result.stdout.strip()
    except (OSError, UnicodeError, subprocess.TimeoutExpired):
        return "not_recorded"
    return "not_recorded"


def _git(*args: str) -> str:
    completed = subprocess.run(["git", "-C", str(CHECKOUT), *args], capture_output=True, text=True,
                               timeout=30, check=False)
    if completed.returncode != 0:
        raise ValueError("this is not a readable git checkout")
    return completed.stdout.strip()


def export_commit(destination: Path) -> Path:
    """Copy the exact committed tree, so the install matches the receipt's tree."""
    source = destination / "source"
    source.mkdir(mode=0o700)
    archive = subprocess.Popen(["git", "-C", str(CHECKOUT), "archive", "--format=tar", "HEAD"],
                               stdout=subprocess.PIPE)
    try:
        extracted = subprocess.run(["tar", "-x", "-f", "-", "-C", str(source)], stdin=archive.stdout,
                                   capture_output=True, timeout=120, check=False)
    finally:
        archive.stdout.close()
        archived = archive.wait(timeout=120)
    if archived != 0 or extracted.returncode != 0:
        raise ValueError("could not copy the committed tree")
    return source


def hardware_architecture() -> str:
    try:
        if _setup.darwin_flag(b"hw.optional.arm64") is True:
            return "arm64"
        # The arm64 key may be absent on Intel. Require a native x86 process as well.
        if platform.machine() == "x86_64" and not _setup.rosetta_translated("darwin"):
            return "x86_64"
    except (AttributeError, OSError, ValueError):
        return "unknown"
    return "unknown"


def build_receipt(selected: dict, home: str, source: Path, run=run_row) -> dict:
    architecture = hardware_architecture()
    rows = []
    for minor in QUALIFIED:
        if minor not in selected:
            continue
        executable, found = selected[minor]
        row = {"python": found["version"], "minor": ".".join(map(str, minor)),
               "executable": redact(executable, home), "source": source_kind(executable),
               "process_architecture": found["machine"], "translated": found["translated"]}
        if architecture not in {"arm64", "x86_64"}:
            row.update(status="refused", reason="hardware architecture unknown. Retry in ordinary Terminal without elevation.")
        elif found["translated"] is None:
            row.update(status="refused", reason="Python translation status unknown. Retry in ordinary Terminal without elevation.")
        elif found["translated"] is not False or found["machine"] != architecture:
            row.update(status="refused", reason="not a native process for this Mac")
        else:
            with tempfile.TemporaryDirectory(prefix="megalodon-owned-mac-") as directory:
                row["results"] = run(executable, Path(directory), source)
            row["status"] = "passed" if all(r["status"] == "passed" for r in row["results"]) else "failed"
        rows.append(row)
    return {
        "schema": SCHEMA,
        "commit": _git("rev-parse", "--verify", "HEAD"),
        "tree": _git("rev-parse", "--verify", "HEAD^{tree}"),
        "macos": {"version": _command_output(["/usr/bin/sw_vers", "-productVersion"]),
                  "build": _command_output(["/usr/bin/sw_vers", "-buildVersion"])},
        "hardware": {"architecture": architecture,
                     "model": _command_output(["/usr/sbin/sysctl", "-n", "hw.model"])},
        "rows": rows,
        "missing": [".".join(map(str, minor)) for minor in QUALIFIED if minor not in selected],
        "not_run": list(NOT_RUN),
        "scope": "owned-Mac M1 synthetic sample receipt; not platform acceptance or a catalog change",
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--python", action="append", default=[], metavar="PATH",
                        help="absolute interpreter to use (repeatable); default: search")
    parser.add_argument("--output", type=Path, help="also write the receipt to this new file (mode 0600)")
    args = parser.parse_args(argv)
    if sys.platform != "darwin" or os.geteuid() == 0:
        print("macos_owned_receipt: run on macOS as an ordinary user.", file=sys.stderr)
        return 2
    try:
        if _git("status", "--porcelain", "--untracked-files=no"):
            raise ValueError("commit or set aside tracked changes first; a receipt names one exact tree")
        if any(not os.path.isabs(path) for path in args.python):
            raise ValueError("--python must name absolute interpreter paths")
        if args.output is not None and (args.output.exists() or args.output.is_symlink()):
            # Refuse before installing or running anything; the receipt never replaces a file.
            raise ValueError("--output already exists; choose a new file name")
        selected = select(args.python or default_candidates())
        if not selected:
            raise ValueError("no CPython 3.11 to 3.15 was found; nothing was installed or run")
        with tempfile.TemporaryDirectory(prefix="megalodon-owned-mac-source-") as directory:
            receipt = build_receipt(selected, os.path.expanduser("~"), export_commit(Path(directory)))
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        print(f"macos_owned_receipt: {exc}", file=sys.stderr)
        return 2
    text = json.dumps(receipt, indent=2, sort_keys=True)
    print(text)
    if args.output is not None:
        try:
            descriptor = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
                                 0o600)
        except FileExistsError:
            print("macos_owned_receipt: --output already exists; the receipt above was not saved",
                  file=sys.stderr)
            return 2
        except OSError as exc:
            print(f"macos_owned_receipt: could not create --output ({exc.strerror}); the receipt above was not saved",
                  file=sys.stderr)
            return 2
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(text + "\n")
    return 0 if all(row["status"] == "passed" for row in receipt["rows"]) else 1


if __name__ == "__main__":
    raise SystemExit(main())
