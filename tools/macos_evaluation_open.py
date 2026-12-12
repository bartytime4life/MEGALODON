"""Open one explicitly confirmed, fresh private Mac synthetic dashboard."""
from __future__ import annotations

import json
import os
from pathlib import Path
import platform
import re
import stat
import subprocess
import sys
import tempfile

CONFIRM = "OPEN SYNTHETIC EVALUATION"
# Same qualified Mac interpreters as tools/source_evaluation_setup.py.
DARWIN_PYTHON_VERSIONS = ((3, 11), (3, 12), (3, 13), (3, 14), (3, 15))


def commands(interpreter: str) -> tuple[list[str], list[str]]:
    return (
        [interpreter, "-I", "-m", "megalodon", "run", "--source", "sample", "--max-events", "14"],
        [interpreter, "-I", "-m", "megalodon", "dashboard", "--host", "127.0.0.1", "--port",
         "8797", "--require-sign-in", "--no-auto-companions"],
    )


def _require_environment(source: Path) -> None:
    from megalodon.execution_boundary import require_effects_allowed
    require_effects_allowed()
    if (sys.platform != "darwin" or os.getuid() == 0 or os.geteuid() == 0
            or sys.version_info[:2] not in DARWIN_PYTHON_VERSIONS
            or platform.machine() not in {"arm64", "x86_64"}):
        raise ValueError("Mac core evaluation requires an ordinary native Python 3.11, 3.12, 3.13, 3.14 or 3.15 session")
    venv = source / ".venv"
    if source.resolve() != source or venv.is_symlink() or Path(sys.prefix).resolve() != venv:
        raise ValueError("use this reviewed checkout's own private evaluation environment")
    for path in (source, venv):
        metadata = path.stat()
        if not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != os.getuid() or metadata.st_mode & 0o022:
            raise ValueError("use an owner-controlled checkout and environment")
    import megalodon
    if not Path(megalodon.__file__).resolve().is_relative_to(venv):
        raise ValueError("the core package was not installed in this evaluation environment")


def _valid_sample(value: object) -> bool:
    return (isinstance(value, dict) and value.get("source") == "sample"
            and value.get("status") == "completed"
            and value.get("termination_reason") == "source_exhausted"
            and type(value.get("processed")) is int and value["processed"] == 13)


def run(source: Path, *, finder: bool = False) -> int:
    _require_environment(source)
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        raise ValueError("an interactive local terminal is required")
    print("MEGALODON • macOS read-only core evaluation")
    print("This opens a fresh synthetic sample only; no existing evidence is read or overwritten.")
    print("Nothing starts capture, models, background tools, host changes or login items.")
    print("The password is displayed in this terminal; keep it private. Stop with Ctrl+C.")
    if finder:
        # The app ships a copy of this file. Only its own native dialog can confirm.
        binary = Path(__file__).resolve().parents[1] / "MacOS" / "MEGALODON"
        if binary.parent.parent.name != "Contents" or binary.parent.parent.parent.suffix != ".app":
            raise ValueError("Finder requires the application bundle")
        result = subprocess.run([str(binary), "--confirm"], check=False).returncode
        if result in (10, 11):
            print("No new sample started.")
            return 0
        if result != 0:
            raise ValueError("Finder confirmation unavailable")
        print("Sign in as megalodon using the temporary password below. Keep Terminal open.")
    elif input(f"Type {CONFIRM} to continue: ") != CONFIRM:
        print("Cancelled. No evaluation created.")
        return 0
    # Recheck immediately before writing. Keep generated synthetic data in a
    # dedicated private checkout-local temporary folder.
    _require_environment(source)
    with tempfile.TemporaryDirectory(prefix="macos-evaluation-", dir=source) as run_dir:
        # Only synthetic sample data lives here; it is removed with this exact
        # temporary directory after the dashboard returns. No real data use.
        root = Path(run_dir)
        sample, view = commands(sys.executable)
        print("Preparing synthetic sample…", flush=True)
        if finder:
            view.append("--open-browser")
        completed = subprocess.run(sample, cwd=root, stdin=subprocess.DEVNULL,
                                   capture_output=True, timeout=60, check=False)
        if completed.returncode != 0:
            # Only a closed storage diagnostic is shown; never echo raw child output.
            diagnostic = re.fullmatch(rb"megalodon: (STORAGE_PATH:[A-Z_]{1,48})\s*", completed.stderr)
            reason = diagnostic.group(1).decode("ascii") if diagnostic else "UNCLASSIFIED"
            print("MACOS_EVALUATION:SAMPLE_FAILED:" + reason, file=sys.stderr)
            return 2
        if len(completed.stdout) > 16384 or not _valid_sample(json.loads(completed.stdout)):
            print("MACOS_EVALUATION:SAMPLE_RECEIPT_REFUSED", file=sys.stderr)
            raise ValueError("synthetic sample receipt did not qualify")
        print("Synthetic sample ready. Open http://127.0.0.1:8797 in your browser after the terminal reports ready.")
        print("This disposable synthetic directory is removed when the evaluation ends.", flush=True)
        return subprocess.run(view, cwd=root, check=False).returncode


def main() -> int:
    try:
        if sys.argv[1:] == ["--finder"]:
            return run(Path.home() / "MEGALODON-Mac", finder=True)
        if sys.argv[1:]:
            return 2
        return run(Path(__file__).absolute().parent.parent)
    except KeyboardInterrupt:
        print("Evaluation stopped.")
        return 130
    except (OSError, ValueError, ImportError, subprocess.SubprocessError, EOFError) as exc:
        print(f"Evaluation stopped: {type(exc).__name__}. Review the Mac setup guide.", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
