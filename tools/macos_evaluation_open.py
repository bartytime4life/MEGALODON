"""Open one explicitly confirmed, fresh private Mac synthetic dashboard."""
from __future__ import annotations

from contextlib import chdir, contextmanager
from datetime import datetime, timezone
import errno
import json
import os
from pathlib import Path
import platform
import re
import signal
import socket
import stat
import subprocess
import sys
import tempfile

CONFIRM = "OPEN SYNTHETIC EVALUATION"
# Same qualified Mac interpreters as tools/source_evaluation_setup.py.
DARWIN_PYTHON_VERSIONS = ((3, 11), (3, 12), (3, 13), (3, 14), (3, 15))


DEFAULT_PORT = 8797
PORTS = range(DEFAULT_PORT, DEFAULT_PORT + 10)


def requested_port(args: list[str]) -> int | None:
    if not args:
        return None
    if (len(args) == 2 and args[0] == "--port" and re.fullmatch("[1-9][0-9]{3,4}", args[1])
            and 1024 <= int(args[1]) <= 65535):
        return int(args[1])
    raise ValueError("Use no arguments or --port followed by a number from 1024 to 65535")


def available_port(requested: int | None) -> int:
    # Only bind. Never connect to a listener or reuse another process's URL.
    # The real server still has to bind and announce readiness itself.
    for port in PORTS if requested is None else (requested,):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                probe.bind(("127.0.0.1", port))
            except OSError as exc:
                if exc.errno != errno.EADDRINUSE:
                    raise
            else:
                return port
    raise ValueError("Port busy. Close your previous sample or choose a different --port")


def commands(interpreter: str, port: int = DEFAULT_PORT) -> tuple[list[str], list[str]]:
    return (
        [interpreter, "-I", "-m", "megalodon", "run", "--source", "sample", "--max-events", "14"],
        [interpreter, "-I", "-m", "megalodon", "dashboard", "--host", "127.0.0.1", "--port",
         str(port), "--require-sign-in", "--no-auto-companions"],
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


@contextmanager
def _watch_launcher():
    # If the Finder app crashes, close only this child. Never target a PID.
    parent = os.environ.get("MEGALODON_APP_PARENT")
    if parent is None:
        yield
        return
    if parent == "1" or str(os.getppid()) != parent:
        raise ValueError("launcher unavailable")

    def check_parent(*_):
        if str(os.getppid()) != parent:
            signal.setitimer(signal.ITIMER_REAL, 0)
            raise KeyboardInterrupt

    previous = signal.signal(signal.SIGALRM, check_parent)
    try:
        signal.setitimer(signal.ITIMER_REAL, 2, 2)
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


def run(source: Path, port: int | None = None) -> int:
    _require_environment(source)
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        raise ValueError("an interactive local terminal is required")
    print("MEGALODON • macOS read-only core evaluation")
    print("This opens a fresh synthetic sample only; no existing evidence is read or overwritten.")
    print("Nothing starts capture, models, background tools, host changes or login items.")
    print("The password is displayed in this terminal; keep it private. Stop with Ctrl+C.")
    if input(f"Type {CONFIRM} to continue: ") != CONFIRM:
        print("Cancelled. No evaluation created.")
        return 0
    # Recheck immediately before writing. Keep generated synthetic data in a
    # dedicated private checkout-local temporary folder.
    _require_environment(source)
    with _watch_launcher(), tempfile.TemporaryDirectory(prefix="macos-evaluation-", dir=source) as run_dir:
        # Only synthetic sample data lives here; it is removed with this exact
        # temporary directory after the dashboard returns. No real data use.
        root = Path(run_dir)
        sample, _ = commands(sys.executable)
        print("Preparing synthetic sample…", flush=True)
        sample_since = datetime.now(timezone.utc)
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
        try:
            view = commands(sys.executable, available_port(port))[1]
        except ValueError:
            print("Dashboard port busy. Choose an unused port with --port 8798 or another number.",
                  file=sys.stderr)
            return 2
        print("Synthetic sample ready. Use the local address printed when the dashboard starts.")
        print("This disposable synthetic directory is removed when the evaluation ends.", flush=True)
        # Run the same CLI in this process so the app owns one long-lived
        # child and Stop cannot leave a separate server holding the database.
        from megalodon.cli import main as cli_main
        with chdir(root):
            try:
                # Only this path has prepared and checked a fresh private sample.
                cli_main(view[4:], macos_sample_since=sample_since)
            except SystemExit as exc:
                return exc.code if type(exc.code) is int else 2
        return 2


def main() -> int:
    try:
        return run(Path(__file__).absolute().parent.parent, requested_port(sys.argv[1:]))
    except KeyboardInterrupt:
        print("Evaluation stopped.")
        return 130
    except (OSError, ValueError, ImportError, subprocess.SubprocessError, EOFError) as exc:
        print(f"Evaluation stopped: {type(exc).__name__}. Review the Mac setup guide.", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
