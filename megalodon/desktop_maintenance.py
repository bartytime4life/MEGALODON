"""Interactive Linux desktop maintenance; never called by the browser HUD.

Only an ordinary user's terminal can authorize an operation. The existing
installer owns activation, rollback, uninstall scope and the maintenance lock.
"""

from __future__ import annotations

import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from . import execution_boundary, local_install


REPOSITORY = "https://github.com/bartytime4life/MEGALODON.git"
GIT = "/usr/bin/git"
COMMIT = re.compile(r"[0-9a-f]{40}\Z")


def _git_environment() -> dict[str, str]:
    env = {key: value for key, value in os.environ.items()
           if not key.startswith(("GIT_", "LD_", "PYTHON"))}
    env.update({
        "PATH": "/usr/bin:/bin",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_TERMINAL_PROMPT": "0",
    })
    return env


def _git(directory: Path, args: list[str], *, identity: bool = False) -> str:
    if not os.access(GIT, os.X_OK):
        raise local_install.InstallError("Git is unavailable at /usr/bin/git; use the manual update guide")
    try:
        result = subprocess.run(
            [GIT, "--no-pager", "-c", "core.hooksPath=/dev/null", "-c", "credential.helper=",
             "-c", "http.followRedirects=false", *args],
            cwd=directory, env=_git_environment(), stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE if identity else subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, timeout=180, check=False, text=True,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise local_install.InstallError("the reviewed GitHub source could not be prepared") from exc
    if result.returncode:
        raise local_install.InstallError(f"Git {args[0]} did not complete (exit {result.returncode})")
    return result.stdout.strip() if identity else ""


def _stage_source(directory: Path, commit: str) -> Path:
    if COMMIT.fullmatch(commit) is None:
        raise local_install.InstallError("enter an exact 40-character reviewed Git commit")
    # Fresh, private staging contains no local checkout config or hooks. No
    # branch checkout, existing repo, credentials, or user-selected URL is used.
    _git(directory, ["init", "--quiet", "--template="])
    _git(directory, ["fetch", "--quiet", "--depth=1", "--no-tags", "--no-recurse-submodules", REPOSITORY, commit])
    if _git(directory, ["rev-parse", "--verify", "FETCH_HEAD^{commit}"], identity=True) != commit:
        raise local_install.InstallError("fetched commit does not match the reviewed identity")
    _git(directory, ["checkout", "--quiet", "--detach", commit])
    if _git(directory, ["rev-parse", "--verify", "HEAD^{commit}"], identity=True) != commit:
        raise local_install.InstallError("staged commit does not match the reviewed identity")
    # The legacy installer copies these top-level inputs. Refuse a staged
    # symbolic link rather than letting a build resolve it outside staging.
    for name in ("pyproject.toml", "README.md", "LICENSE", "MANIFEST.in", "megalodon"):
        if (directory / name).is_symlink():
            raise local_install.InstallError("the staged source has a linked build input")
    return directory


def _maintain(action: str) -> int:
    execution_boundary.require_effects_allowed()
    local_install._require_supported_user()
    if action not in {"update", "uninstall"}:
        raise local_install.InstallError("unsupported desktop maintenance action")
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        raise local_install.InstallError("open this action in an interactive local terminal")
    paths = local_install.install_paths()
    code, _receipt = local_install.status(paths)
    if code != 0:
        raise local_install.InstallError("the desktop installation is not ready; check status and review the manual guide")
    manifest = local_install._load_manifest(paths)
    if manifest is None:
        raise local_install.InstallError("the desktop installation changed; reopen maintenance")
    print(f"MEGALODON desktop • {manifest['version']} • {manifest['active_release']}")
    print("Only this user's managed desktop release is selected. Settings and saved evidence are retained.")
    print("Source checkouts, separately scheduled jobs, companion tools and models are not changed.")
    if action == "update":
        print("Use the full commit SHA from an independently reviewed newer GitHub revision.")
        print("The commit is not automatically approved or selected by this tool.")
        commit = input("Reviewed commit SHA (Enter cancels): ").strip()
        if not commit:
            print("Cancelled. Nothing changed.")
            return 0
        if COMMIT.fullmatch(commit) is None:
            raise local_install.InstallError("enter an exact 40-character lowercase Git commit")
        print(f"Fetch and install {commit} from {REPOSITORY} into the private desktop release manager.")
        print("The package build may download build requirements; an existing HUD may restart.")
        confirmation = "UPDATE MEGALODON"
    else:
        print("Close active work and verify backups before removing the selected desktop application.")
        print("The managed HUD service and launchers will be removed. This is not full PC removal.")
        confirmation = "UNINSTALL MEGALODON"
    if input(f"Type {confirmation} to proceed (anything else cancels): ") != confirmation:
        print("Cancelled. Nothing changed.")
        return 0

    # Recheck the exact selected manifest under the existing lock after the
    # operator confirms. A second maintenance action cannot replace the target.
    if not os.path.lexists(paths.app):
        raise local_install.InstallError("the desktop installation changed; reopen maintenance and review it again")
    local_install._owned_directory(paths.app, private=True)
    with local_install._mutation_lock(paths):
        if local_install._load_manifest(paths) != manifest or local_install.status(paths)[0] != 0:
            raise local_install.InstallError("the desktop installation changed; reopen maintenance and review it again")
        if action == "uninstall":
            result = local_install._uninstall_selected(paths)
            if result["status"] != "removed":
                raise local_install.InstallError("desktop removal did not complete")
            print("MEGALODON desktop removed. Settings and saved evidence preserved.")
        else:
            print("Preparing the reviewed GitHub source…", flush=True)
            with tempfile.TemporaryDirectory(prefix="maintenance-source-", dir=paths.app) as temporary:
                source, pyproject = local_install._validated_source(_stage_source(Path(temporary), commit))
                local_install._prepare_directories(paths)
                print("Building and checking the private application release…", flush=True)
                result = local_install._install_selected(source, pyproject, paths)
            print(f"MEGALODON {result['version']} installed from requested commit {commit}.")
    return 0


def run_interactive(action: str, *, from_menu: bool = False) -> int:
    try:
        return _maintain(action)
    except execution_boundary.Stage0Denied:
        print(execution_boundary.DENIAL, file=sys.stderr)
        return 2
    except (EOFError, KeyboardInterrupt):
        print("Maintenance interrupted. Check the installed status before retrying.", file=sys.stderr)
        return 2
    except (local_install.InstallError, OSError) as exc:
        print(f"MEGALODON maintenance stopped: {exc}", file=sys.stderr)
        return 2
    finally:
        if from_menu and not execution_boundary.effects_denied() and sys.stdin.isatty() and sys.stdout.isatty():
            try:
                input("Press Enter to close this maintenance window.")
            except (EOFError, KeyboardInterrupt):
                pass
