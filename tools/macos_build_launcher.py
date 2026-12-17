"""Build a local, checkout-bound Mac launcher. Never replace an existing app."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import plistlib
import stat
import struct
import subprocess
import sys
import tempfile

IDENTIFIER = "org.megalodon.local-sample"
ICON_SHA256 = "19cbd718bfe10997728bb944f390c06402cba0cc5e1a8343554ff88e804a4802"


def icon(png: bytes) -> bytes:
    # ic10 is the 1024px PNG representation. Use the reviewed artwork directly.
    if hashlib.sha256(png).hexdigest() != ICON_SHA256:
        raise ValueError("unexpected app icon")
    return struct.pack(">4sI4sI", b"icns", len(png) + 16, b"ic10", len(png) + 8) + png


def _run(*args: str | Path) -> None:
    subprocess.run(list(args), stdin=subprocess.DEVNULL, check=True, timeout=180)


def _check_package(root: Path, installed: Path) -> None:
    # An existing .venv may still contain an earlier dashboard or CLI.
    source = root / "megalodon"
    if not installed.is_relative_to(root / ".venv"):
        raise ValueError("wrong installation")
    for name in ("dashboard_macos.py", "dashboard_macos_sample.py", "dashboard.py", "dashboard_settings.py",
                 "dashboard_signin.py", "cli.py", "execution_boundary.py"):
        if (source / name).read_bytes() != (installed / name).read_bytes():
            raise ValueError("stale installation")


def build(root: Path) -> None:
    from megalodon.execution_boundary import require_effects_allowed
    require_effects_allowed()
    if sys.platform != "darwin" or os.geteuid() == 0 or os.getuid() == 0:
        raise ValueError("ordinary Mac account required")
    venv = root / ".venv"
    if root.resolve() != root or Path(sys.prefix).resolve() != venv:
        raise ValueError("use this checkout's environment")
    for folder in (root, venv, venv / "bin", root / "tools", root / "packaging", root / "packaging/macos"):
        info = folder.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o022:
            raise ValueError("private local checkout required")
    source = root / "packaging/macos"
    target = root / "MEGALODON.app"
    identity = f"{root.stat().st_dev}:{root.stat().st_ino}"
    if target.exists() or target.is_symlink():
        # Do not execute an existing application on a second setup attempt.
        raise FileExistsError
    import megalodon
    _check_package(root, Path(megalodon.__file__).resolve().parent)
    with tempfile.TemporaryDirectory(prefix=".megalodon-build-", dir=root) as temp:
        app = Path(temp) / target.name
        contents = app / "Contents"
        (contents / "MacOS").mkdir(parents=True)
        (contents / "Resources").mkdir()
        info = plistlib.loads((source / "Info.plist").read_bytes())
        info.update(CFBundleIdentifier=IDENTIFIER, CFBundleName="MEGALODON",
                    CFBundleDisplayName="MEGALODON", CFBundleExecutable="MEGALODON",
                    MEGALODONCheckout=identity)
        (contents / "Info.plist").write_bytes(plistlib.dumps(info))
        (contents / "Resources/MEGALODON.icns").write_bytes(icon((source / "megalodon-icon.png").read_bytes()))
        _run("/usr/bin/xcrun", "swiftc", "-swift-version", "5", "-O", "-framework", "AppKit",
             "-module-cache-path", Path(temp) / "modules", source / "LocalLauncher.swift",
             "-o", contents / "MacOS/MEGALODON")
        _run("/usr/bin/codesign", "--force", "--sign", "-", "--timestamp=none", app)
        _run("/usr/bin/codesign", "--verify", "--strict", app)
        _run(contents / "MacOS/MEGALODON", "--self-test")
        if target.exists() or target.is_symlink():
            raise FileExistsError
        app.rename(target)


if __name__ == "__main__":
    try:
        if len(sys.argv) != 1:
            raise ValueError("unexpected argument")
        build(Path(__file__).absolute().parent.parent)
    except FileExistsError:
        sys.exit("MEGALODON.app already exists. Open the app you built here, or use a fresh checkout.")
    except (OSError, ImportError, ValueError, subprocess.SubprocessError):
        sys.exit("Could not build the Mac app. Check the private checkout and Apple tools. "
                 "You can still use Open-MEGALODON-Evaluation.command.")
