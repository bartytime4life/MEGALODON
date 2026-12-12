"""Explicit first-run source evaluation setup for Windows and macOS.

This is not the Linux desktop installer or a native release. It only prepares
a new checkout-local Python environment and checks CLI help.
"""
import argparse
import ctypes
import errno
import os
from pathlib import Path
import platform
import stat
import subprocess
import sys


CONFIRMATION = "INSTALL CORE EVALUATION"
# Qualified Mac interpreters: 3.11, 3.12 and 3.13 (python.org installers end
# at 3.11.9, 3.12.10 and 3.13.17; Homebrew follows their source-only security
# releases)
# and 3.14 and 3.15, which still have python.org installers. Keep in step with the
# launcher, the synthetic dashboard opener and the readiness view.
DARWIN_PYTHON_VERSIONS = ((3, 11), (3, 12), (3, 13), (3, 14), (3, 15))


def supported_profile(system: str, machine: str, version: tuple[int, int]) -> bool:
    return (
        (system == "win32" and machine in {"AMD64", "x86_64"} and version == (3, 13))
        or (system == "darwin" and machine in {"arm64", "x86_64"}
            and tuple(version) in DARWIN_PYTHON_VERSIONS)
    )


def elevated(system: str) -> bool:
    if system == "win32":
        # Inability to evaluate privilege must not allow setup.
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    if system == "darwin":
        return os.getuid() == 0 or os.geteuid() == 0
    return True


def darwin_flag(name: bytes) -> bool | None:
    """Return None only for an absent key. A denied or malformed read is inconclusive."""
    libc = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
    value = ctypes.c_int(0)
    size = ctypes.c_size_t(ctypes.sizeof(value))
    if libc.sysctlbyname(name, ctypes.byref(value),
                         ctypes.byref(size), None, ctypes.c_size_t(0)) != 0:
        if ctypes.get_errno() == errno.ENOENT:
            return None
        raise ValueError("Mac system query unavailable. Retry in ordinary Terminal without elevated privileges")
    if size.value != ctypes.sizeof(value) or value.value not in (0, 1):
        raise ValueError("Mac system query returned an unexpected result")
    return value.value == 1


def rosetta_translated(system: str) -> bool:
    """Apple treats an absent proc_translated key as native. Other errors stop setup."""
    return system == "darwin" and darwin_flag(b"sysctl.proc_translated") is True


# Locations where a macOS checkout is not private and local: mounted disk
# images, external or network volumes, iCloud Drive and File Provider sync
# folders (Dropbox, OneDrive, Google Drive, Box and similar).
DARWIN_REFUSED_ROOTS = ("/Volumes",)
DARWIN_REFUSED_HOME = (("Library", "Mobile Documents"), ("Library", "CloudStorage"))
# These may be synced by iCloud "Desktop & Documents"; advise, do not refuse.
DARWIN_ADVISORY_HOME = (("Desktop",), ("Documents",))


def _within(path: Path, root: Path) -> bool:
    # APFS is case-insensitive by default; compare folded components.
    parts = [part.casefold() for part in path.parts]
    prefix = [part.casefold() for part in root.parts]
    return parts[:len(prefix)] == prefix


def darwin_location(source: Path, home: Path) -> str | None:
    """Refuse non-private Mac locations; return an advisory or None."""
    for root in DARWIN_REFUSED_ROOTS:
        if _within(source, Path(root)):
            raise ValueError(
                "source is on a mounted or external volume; copy it into a new "
                "private folder in your home folder"
            )
    for parts in DARWIN_REFUSED_HOME:
        if _within(source, home.joinpath(*parts)):
            raise ValueError(
                "source is in a cloud-synced folder; copy it into a new "
                "private, non-synced folder in your home folder"
            )
    for parts in DARWIN_ADVISORY_HOME:
        if _within(source, home.joinpath(*parts)):
            return (
                f"Note: {parts[0]} may be synced by iCloud Desktop & Documents. "
                "If that is on, stop and use a non-synced folder instead."
            )
    return None


def _darwin_home() -> Path:
    import pwd  # POSIX only; HOME can be overridden, the account record cannot.
    return Path(pwd.getpwuid(os.getuid()).pw_dir)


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
    if system == "darwin":
        darwin_location(source, _darwin_home())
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
            found = "{}.{} on {}/{}".format(*sys.version_info[:2], system, platform.machine())
            raise ValueError(
                f"found Python {found}; use Windows x64 CPython 3.13 or macOS arm64/x64 CPython 3.11, 3.12, 3.13, 3.14 or 3.15"
            )
        if rosetta_translated(system):
            raise ValueError(
                "this Python runs under Rosetta translation; on Apple Silicon use a native arm64 Python 3.15, 3.14, 3.13, 3.12 or 3.11"
            )
        if elevated(system):
            raise ValueError("run as an ordinary, non-elevated user")
        preflight(source, system)
        if system == "darwin" and (advice := darwin_location(source, _darwin_home())):
            print(advice)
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
