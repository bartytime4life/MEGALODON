"""Checkout-bound Finder update. No HTTP handler, arbitrary source or in-place replacement."""
from __future__ import annotations

from contextlib import redirect_stdout
import os
from pathlib import Path
import platform
import select
import stat
import subprocess
import sys
import tempfile

from megalodon import desktop_maintenance as desktop, execution_boundary

ROOT = Path(__file__).absolute().parent.parent
FAILURES = (ValueError, OSError, subprocess.SubprocessError)


def _owner() -> None:
    execution_boundary.require_effects_allowed()
    if (sys.platform != "darwin" or os.getuid() == 0 or os.geteuid() != os.getuid()
            or os.getppid() <= 1 or os.environ.get("MEGALODON_APP_PARENT") != str(os.getppid())
            or Path(sys.prefix).resolve() != ROOT / ".venv"):
        raise ValueError("ordinary Finder launch required")


def _private(folder: Path) -> None:
    info = folder.lstat()
    if (folder.resolve() != folder or not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.getuid() or info.st_mode & 0o022):
        raise ValueError("private checkout required")


def _verified() -> str:
    _owner()
    # The terminal helper prints review links. Keep stdout protocol-only.
    with redirect_stdout(sys.stderr):
        sha = desktop._tested_main()
    if not sha or not desktop.COMMIT.fullmatch(sha):
        raise ValueError("no verified revision")
    return sha


def _emit(line: str) -> None:
    print(line, flush=True)


def _approved(plan: str) -> bool:
    _emit(plan)
    if not select.select([sys.stdin], [], [], 300)[0]:
        return False
    return sys.stdin.buffer.readline(512) == ("approve " + plan + "\n").encode("ascii")


def _build(sha: str) -> str:
    _owner()
    from tools import source_evaluation_setup as setup

    home = setup._darwin_home()
    parent = home / "MEGALODON-Evaluations"
    parent.mkdir(mode=0o700, exist_ok=True)
    _private(parent)
    setup.darwin_location(parent, home)
    destination = Path(tempfile.mkdtemp(prefix=f"update-{sha[:12]}-", dir=parent))
    _emit("download")
    desktop._stage_source(destination, sha)
    _private(destination / "tools")
    builder = destination / "tools/macos_build_launcher.py"
    if not stat.S_ISREG(builder.lstat().st_mode):
        raise ValueError("launcher missing")
    setup.preflight(destination, "darwin")
    _emit("build")

    def execute(args: list[str]) -> None:
        _owner()
        subprocess.run(args, cwd=destination, env=setup._environment(), stdin=subprocess.DEVNULL,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=600, check=True)

    for args in setup.commands(destination, "darwin", sys.executable):
        execute(args)
    _emit("sign")
    execute([str(destination / ".venv/bin/python"), "-IB", "tools/macos_build_launcher.py"])
    _private(destination / "MEGALODON.app")
    return destination.name


def _checkout() -> str:
    _owner()
    if not stat.S_ISDIR((ROOT / ".git").lstat().st_mode):
        raise ValueError("a local Git checkout is required")
    return desktop._git(ROOT, ["rev-parse", "--verify", "HEAD^{commit}"], identity=True)


def run(include_tools: bool) -> int:
    _owner()
    from tools import macos_update_brew as brew, source_evaluation_setup as setup

    if (not setup.supported_profile("darwin", platform.machine(), sys.version_info[:2])
            or setup.rosetta_translated("darwin")):
        raise ValueError("native Python required")
    _emit("local")
    current = _checkout()
    if not desktop.COMMIT.fullmatch(current):
        raise ValueError("unrecognized checkout")
    _emit("github")
    sha = _verified()
    packages = ()
    if include_tools:
        _emit("inventory")
        packages = brew.discover()
    if sha == current and not packages:
        _emit("current")
        return 0
    plan = " ".join(("review", current, sha, *packages))
    if not _approved(plan):
        _emit("cancelled")
        return 0
    _owner()
    _emit("recheck")
    if current != _checkout() or sha != _verified():
        raise ValueError("offer changed")
    if sha != current:
        name = _build(sha)
        _emit("built " + name)
    if packages:
        _owner()
        _emit("packages")
        brew.upgrade(packages)
    _emit("done")
    return 0


def main() -> int:
    try:
        _owner()
        if sys.argv[1:] not in (["--app-only"], ["--with-tools"]):
            return 2
        for folder in (ROOT, ROOT / "tools", ROOT / ".venv", ROOT / ".venv/bin"):
            _private(folder)
        for script in ("macos_update_brew.py", "macos_companion_check.py", "source_evaluation_setup.py"):
            meta = (ROOT / "tools" / script).lstat()
            if not stat.S_ISREG(meta.st_mode) or meta.st_mode & 0o022 or meta.st_uid != os.getuid():
                return 2
        os.umask(0o077)
        sys.path.append(str(ROOT))
        return run(sys.argv[1] == "--with-tools")
    except FAILURES:
        return 2


if __name__ == "__main__":
    sys.exit(main())
