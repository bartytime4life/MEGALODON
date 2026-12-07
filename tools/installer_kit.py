"""Stage/verify an unsigned core evaluation kit; never install or launch it."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import stat

MAX_WHEEL = 64 * 1024 * 1024
WHEEL_NAME = re.compile(r"megalodon_defense-[0-9]+(?:\.[0-9]+){1,3}-py3-none-any\.whl")
SOURCE_PIN = re.compile(r"[0-9a-f]{40}")
MAX_MANIFEST = 2048
LABEL = "MEGALODON_CORE_EVALUATION_KIT_V1"


def _read(path: Path, maximum: int) -> bytes:
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_size > maximum:
        raise ValueError("unexpected file type or size")
    with path.open("rb") as stream:
        value = stream.read(maximum + 1)
    if len(value) > maximum or len(value) != info.st_size:
        raise ValueError("file size changed")
    return value


def _pins(commit: str, tree: str) -> None:
    if not SOURCE_PIN.fullmatch(commit) or not SOURCE_PIN.fullmatch(tree):
        raise ValueError("invalid source pins")


def _wheel_name(name: str) -> None:
    if not WHEEL_NAME.fullmatch(name):
        raise ValueError("unexpected wheel name")


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _json(value: dict) -> bytes:
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")


def _instructions(name: str) -> bytes:
    _wheel_name(name)
    return f"""MEGALODON CORE EVALUATION KIT — UNSIGNED / NOT A RELEASE

This kit contains only a Python core wheel and its source/byte receipt.
Windows Setup copies these files only; the macOS setup assistant encloses
the same kit, and the Linux archive contains the same files. Python is not bundled.
The Mac assistant displays instructions only. Nothing is started or installed
into a Python environment automatically. Do not bypass OS publisher warnings.
No native HUD, capture, firewall, service or companion support is established.

Before use, have the exact source and wheel digest independently reviewed.
candidate.json is a consistency receipt, not a signature or authorization.
Use only a new, private, local directory with a compatible CPython installed;
avoid shared or synced directories. Do not elevate. Copy the verified wheel
there; do not create an environment inside a mounted image or setup folder.

Windows x64: read the repository Windows core acceptance and NTFS ACL
requirements. In PowerShell in that new directory:
  $ErrorActionPreference = 'Stop'
  if (Test-Path -LiteralPath '.venv') {{ throw 'Existing environment; stop.' }}
  py -3.13 -m venv .venv
  if ($LASTEXITCODE -ne 0) {{ throw 'Environment creation failed.' }}
  & .\\.venv\\Scripts\\python.exe -I -m pip install --no-index --no-deps .\\{name}
  if ($LASTEXITCODE -ne 0) {{ throw 'Installation failed.' }}
  & .\\.venv\\Scripts\\python.exe -I -m pip check
  if ($LASTEXITCODE -ne 0) {{ throw 'Dependency check failed.' }}
  & .\\.venv\\Scripts\\python.exe -I -m megalodon --help
  if ($LASTEXITCODE -ne 0) {{ throw 'Core check failed.' }}

Linux / macOS: read the relevant platform acceptance document. In a terminal
in that new directory with Python 3.12 (macOS also qualifies Python 3.11,
3.13, 3.14 and 3.15; there, python3.11, python3.13, python3.14 or python3.15
may replace python3.12 below):
  (
    set -eu
    umask 077
    test ! -e .venv && test ! -L .venv
    python3.12 -m venv .venv
    .venv/bin/python -I -m pip install --no-index --no-deps ./{name}
    .venv/bin/python -I -m pip check
    .venv/bin/python -I -m megalodon --help
  )

This is an evaluation prerequisite check, not operational acceptance.
For a new version, prepare a separate reviewed kit and new environment;
keep the previous environment and data until replacement is qualified.
Uninstall the core wheel with its private environment's Python:
  Windows: & .\\.venv\\Scripts\\python.exe -I -m pip uninstall megalodon-defense
  Linux/macOS: .venv/bin/python -I -m pip uninstall megalodon-defense
Review pip's confirmation. Separately remove the Windows evaluation kit using
Installed Apps, eject the macOS image, or remove the extracted Linux kit files
after checking their contents. These steps do not delete saved data, shared
Python, models or other tools. No automatic full purge is provided.

Repository: https://github.com/bartytime4life/MEGALODON
""".encode("utf-8")


def stage(wheel: Path, destination: Path, commit: str, tree: str) -> None:
    _pins(commit, tree)
    _wheel_name(wheel.name)
    value = _read(wheel, MAX_WHEEL)
    if not value:
        raise ValueError("empty wheel")
    manifest = {
        "schema": LABEL,
        "source_commit": commit,
        "source_tree": tree,
        "wheel": wheel.name,
        "wheel_sha256": _sha(value),
        "wheel_bytes": len(value),
        "release_authorized": False,
    }
    destination.mkdir(mode=0o700, exist_ok=False)
    for name, data in (
        (wheel.name, value),
        ("START-HERE.txt", _instructions(wheel.name)),
        ("candidate.json", _json(manifest)),
    ):
        with (destination / name).open("xb") as stream:
            stream.write(data)


def verify(directory: Path, commit: str, tree: str, manifest_sha256: str) -> dict:
    _pins(commit, tree)
    if directory.is_symlink() or not directory.is_dir():
        raise ValueError("unexpected kit directory")
    if not re.fullmatch(r"[0-9a-f]{64}", manifest_sha256):
        raise ValueError("invalid manifest pin")
    raw = _read(directory / "candidate.json", MAX_MANIFEST)
    if _sha(raw) != manifest_sha256:
        raise ValueError("manifest digest mismatch")
    manifest = json.loads(raw)
    if not isinstance(manifest, dict):
        raise ValueError("manifest type")
    name = manifest.get("wheel")
    if not isinstance(name, str):
        raise ValueError("wheel name type")
    _wheel_name(name)
    if {p.name for p in directory.iterdir()} != {name, "START-HERE.txt", "candidate.json"}:
        raise ValueError("unexpected kit file set")
    wheel = _read(directory / name, MAX_WHEEL)
    expected = {
        "schema": LABEL, "source_commit": commit, "source_tree": tree,
        "wheel": name, "wheel_sha256": _sha(wheel), "wheel_bytes": len(wheel),
        "release_authorized": False,
    }
    if not wheel or raw != _json(expected):
        raise ValueError("manifest content mismatch")
    if _read(directory / "START-HERE.txt", 16384) != _instructions(name):
        raise ValueError("instructions mismatch")
    return expected


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--tree", required=True)
    commands = parser.add_subparsers(dest="command", required=True)
    create = commands.add_parser("stage")
    create.add_argument("wheel", type=Path)
    create.add_argument("directory", type=Path)
    check = commands.add_parser("verify")
    check.add_argument("directory", type=Path)
    check.add_argument("--manifest-sha256", required=True)
    args = parser.parse_args()
    try:
        if args.command == "stage":
            stage(args.wheel, args.directory, args.commit, args.tree)
        else:
            print(_json(verify(args.directory, args.commit, args.tree, args.manifest_sha256)).decode(), end="")
    except (OSError, ValueError, TypeError, RecursionError) as exc:
        raise SystemExit("INSTALLER_KIT:REFUSED") from exc


if __name__ == "__main__":
    main()
