"""Explicit first-run source evaluation setup for Windows and macOS.

This is not the Linux desktop installer or a native release. It only prepares
a new checkout-local Python environment and checks CLI help.
"""
import argparse
import os
from pathlib import Path
import platform
import stat
import subprocess
import sys


CONFIRMATION = "INSTALL CORE EVALUATION"


def supported_profile(system: str, machine: str, version: tuple[int, int]) -> bool:
    return (
        (system == "win32" and machine in {"AMD64", "x86_64"} and version == (3, 13))
        or (system == "darwin" and machine in {"arm64", "x86_64"} and version == (3, 12))
    )


def elevated(system: str) -> bool:
    if system == "win32":
        import ctypes
        # Inability to evaluate privilege must not allow setup.
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    if system == "darwin":
        return os.getuid() == 0 or os.geteuid() == 0
    return True


def _ordinary_path(path: Path) -> os.stat_result:
    result = path.lstat()
    if stat.S_ISLNK(result.st_mode) or (
        getattr(result, "st_file_attributes", 0)
        & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    ):
        raise ValueError("link or reparse point refused")
    return result


def preflight(source: Path, system: str) -> None:
    if source.resolve() != source:
        raise ValueError("source must be a canonical private local directory")
    info = _ordinary_path(source)
    if not stat.S_ISDIR(info.st_mode):
        raise ValueError("source directory required")
    if system == "darwin" and (
        info.st_uid != os.getuid() or info.st_mode & 0o022
    ):
        raise ValueError("source must be owned by you and not shared for writing")
    if not stat.S_ISDIR(_ordinary_path(source / "megalodon").st_mode):
        raise ValueError("source package directory required")
    for path in (source / "pyproject.toml", source / "megalodon" / "__init__.py"):
        if not stat.S_ISREG(_ordinary_path(path).st_mode):
            raise ValueError("source file required")
    # lstat detects a broken symlink or reparse point, unlike exists().
    try:
        (source / ".venv").lstat()
    except FileNotFoundError:
        return
    raise ValueError("existing .venv refused; retain it and use a new checkout")


def _environment() -> dict[str, str]:
    env = {
        key: value
        for key, value in os.environ.items()
        if not key.upper().startswith(("PIP_", "PYTHON"))
    }
    env.update({
        "PIP_CONFIG_FILE": os.devnull,
        "PIP_DISABLE_PIP_VERSION_CHECK": "1",
        "PIP_NO_INPUT": "1",
        "PYTHONNOUSERSITE": "1",
    })
    return env


def commands(source: Path, system: str, interpreter: str) -> tuple[list[str], ...]:
    if system not in {"win32", "darwin"}:
        raise ValueError("unsupported platform")
    venv = source / ".venv"
    python = (
        venv / "Scripts" / "python.exe" if system == "win32"
        else venv / "bin" / "python"
    )
    return (
        [interpreter, "-I", "-m", "venv", str(venv)],
        [str(python), "-I", "-m", "pip", "install", "--no-deps", "--index-url",
         "https://pypi.org/simple", "."],
        [str(python), "-I", "-m", "pip", "check"],
        [str(python), "-I", "-m", "megalodon", "--help"],
    )


def install(source: Path, system: str) -> None:
    # Run the same preflight immediately before the first write. This is an
    # ordinary user's setup, not a guarantee against same-account path races.
    preflight(source, system)
    env = _environment()
    for command in commands(source, system, sys.executable):
        subprocess.run(command, cwd=source, env=env, check=True, timeout=600)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="read-only prerequisite checks; never install")
    args = parser.parse_args(argv)
    source = Path(__file__).absolute().parent.parent
    system = sys.platform
    try:
        if not supported_profile(system, platform.machine(), sys.version_info[:2]):
            raise ValueError("use Windows x64 CPython 3.13 or macOS arm64/x64 CPython 3.12")
        if elevated(system):
            raise ValueError("run as an ordinary, non-elevated user")
        preflight(source, system)
        print("Core evaluation prerequisites found; native desktop support is not established.")
        if args.check:
            return 0
        if not sys.stdin.isatty():
            raise ValueError("interactive confirmation required")
        print("Review the source revision and platform acceptance guide first.")
        print("Use a private, non-synced directory and verify its ownership/ACL.")
        print("Setup creates .venv only for this checkout; pip may obtain build requirements from PyPI.")
        print("No HUD, model, service, capture, companion tool or automatic startup is enabled.")
        if input(f"Type {CONFIRMATION} to continue: ") != CONFIRMATION:
            print("Cancelled. Nothing installed.")
            return 2
        install(source, system)
        print("Core package installed and help checked. Native acceptance remains unproved.")
        print("Use the platform evaluation guide; retain this checkout for updates or removal.")
        return 0
    except ValueError as exc:
        print(f"Setup stopped: {exc}. Review the current .venv before retrying.", file=sys.stderr)
        return 2
    except (OSError, AttributeError, EOFError, KeyboardInterrupt, subprocess.SubprocessError) as exc:
        print(f"Setup stopped: {type(exc).__name__}. Review the error and current .venv before retrying.", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
