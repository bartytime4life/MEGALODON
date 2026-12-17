"""Interactive Linux desktop maintenance; authorized only in the local terminal.

Only an ordinary user's terminal can authorize an operation. The existing
installer owns activation, rollback, uninstall scope and the maintenance lock.
"""

from __future__ import annotations

from datetime import datetime
import http.client
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from . import execution_boundary, local_install


PROJECT = "bartytime4life/MEGALODON"
PROJECT_URL = f"https://github.com/{PROJECT}"
REPOSITORY = PROJECT_URL + ".git"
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


def _github(path: str) -> dict:
    """Public metadata only. No credentials, redirects, downloads or shell commands."""
    execution_boundary.require_effects_allowed()
    connection = http.client.HTTPSConnection("api.github.com", timeout=10)
    try:
        connection.request("GET", f"/repos/{PROJECT}/{path}", headers={
            "User-Agent": "MEGALODON-desktop-update",
            "Accept": "application/vnd.github+json",
        })
        with connection.getresponse() as response:
            if response.status != 200:
                raise local_install.InstallError(f"GitHub returned HTTP {response.status}. Try again later.")
            raw = response.read(512 * 1024 + 1)
            if len(raw) <= 512 * 1024:
                value = json.loads(raw)
                if isinstance(value, dict):
                    return value
    except (OSError, http.client.HTTPException, ValueError, RecursionError) as exc:
        raise local_install.InstallError("Cannot check GitHub right now. Try again later.") from exc
    finally:
        connection.close()
    raise local_install.InstallError("Unexpected GitHub response. No update selected.")


# The checkout-bound Mac app compares Git identities, not installation dates.
_NO_INSTALL_DATE = object()


def _tested_main(installed_at: object = _NO_INSTALL_DATE) -> str | None:
    """Offer only the current main tip with a successful push run and both jobs."""
    execution_boundary.require_effects_allowed()
    commit = _github("git/ref/heads/main").get("object")
    if (not isinstance(commit, dict) or commit.get("type") != "commit"
            or not isinstance(commit.get("sha"), str) or not COMMIT.fullmatch(commit["sha"])):
        raise local_install.InstallError("Could not identify the main revision.")
    sha = commit["sha"]
    runs = _github(f"actions/workflows/ci.yml/runs?branch=main&event=push&head_sha={sha}&per_page=1")
    items = runs.get("workflow_runs")
    if not isinstance(items, list) or len(items) != 1 or not isinstance(items[0], dict):
        raise local_install.InstallError("No CI result for the newest revision yet. Try again later.")
    run = items[0]
    if (run.get("head_sha") != sha or run.get("head_branch") != "main"
            or run.get("event") != "push" or run.get("path") != ".github/workflows/ci.yml"
            or any(type(run.get(k)) is not int or run[k] <= 0 for k in ("id", "run_attempt"))):
        raise local_install.InstallError("Cannot verify the GitHub test run for main.")
    run_id, attempt = run["id"], run["run_attempt"]
    print(f"Review changes: {PROJECT_URL}/commit/{sha}")
    print(f"Test results: {PROJECT_URL}/actions/runs/{run_id}/attempts/{attempt}")
    if run.get("status") != "completed":
        raise local_install.InstallError("GitHub is still checking this revision. Try again later.")
    if run.get("conclusion") != "success":
        raise local_install.InstallError("This revision did not pass CI. Nothing installed.")
    created = run.get("created_at")
    try:
        fmt = "%Y-%m-%dT%H:%M:%SZ"
        if not isinstance(created, str):
            raise ValueError
        started = datetime.strptime(created, fmt)
        if installed_at is not _NO_INSTALL_DATE and not isinstance(installed_at, str):
            raise ValueError
        if isinstance(installed_at, str) and started <= datetime.strptime(installed_at, fmt):
            print("No newer main CI run since installation. Use a reviewed SHA to select another revision.")
            return None
    except (TypeError, ValueError) as exc:
        raise local_install.InstallError("Cannot compare the install and CI dates. Use a reviewed SHA.") from exc
    result = _github(f"actions/runs/{run_id}/attempts/{attempt}/jobs?per_page=100")
    jobs = result.get("jobs")
    if (not isinstance(jobs, list) or result.get("total_count") != len(jobs)
            or not all(isinstance(job, dict) for job in jobs)):
        raise local_install.InstallError("Incomplete GitHub test results.")
    for name in ("test", "wheel-smoke"):
        matches = [job for job in jobs if job.get("name") == name]
        if len(matches) != 1 or any(matches[0].get(k) != v for k, v in {
            "head_sha": sha, "run_id": run_id, "run_attempt": attempt,
            "status": "completed", "conclusion": "success",
        }.items()):
            raise local_install.InstallError(f"Cannot confirm that {name} passed for this revision.")
    print(f"Tests and package checks passed. CI started {created} (UTC).")
    print("Check the changes above before confirming. CI cannot verify your installed source revision.")
    return sha


def _maintain(action: str) -> int:
    execution_boundary.require_effects_allowed()
    local_install._require_supported_user()
    if action not in {"update", "ubuntu", "uninstall"}:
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
    if action == "ubuntu":
        return _ubuntu(paths, manifest)
    print("Only this user's managed desktop release is selected. Settings and saved evidence are retained.")
    print("Source checkouts, separately scheduled jobs, companion tools and models are not changed.")
    guided = False
    if action == "update":
        print("1  Check for updates on GitHub (no installation yet)")
        print("Or paste a full 40-character SHA you have independently reviewed.")
        commit = input("Choose 1, paste a SHA, or press Enter to cancel: ").strip()
        guided = commit == "1"
        if guided:
            print("Checking the latest revision and package tests…", flush=True)
            commit = _tested_main(manifest.get("installed_at"))
            if commit is None:
                return 0
        if not commit:
            print("Cancelled. Nothing changed.")
            return 0
        if COMMIT.fullmatch(commit) is None:
            raise local_install.InstallError("enter an exact 40-character lowercase Git commit")
        print(f"Proposed desktop update: {commit} from {PROJECT_URL}")
        print("The package build may download build requirements; an existing HUD may restart.")
        confirmation = "UPDATE MEGALODON"
    else:
        print("Close active work and verify backups before removing the selected desktop application.")
        print("The managed HUD service and launchers will be removed. This is not full PC removal.")
        confirmation = "UNINSTALL MEGALODON"
    if guided:
        confirmed = input(f"Install reviewed revision {commit[:12]}? [y/N] ").strip().lower() == "y"
    else:
        confirmed = input(f"Type {confirmation} to proceed (anything else cancels): ") == confirmation
    if not confirmed:
        print("Cancelled. Nothing changed.")
        return 0
    if action == "update":
        local_install._require_venv_support()

    return _apply(paths, manifest, action, commit if action == "update" else None)


def _ubuntu(paths, manifest):
    from . import ubuntu_checks, ubuntu_update
    if not ubuntu_update.is_ubuntu():
        raise local_install.InstallError("This update assistant requires Ubuntu.")
    print("\nUPDATE MEGALODON    /    Ubuntu desktop")
    print("Close active HUD work. The desktop may restart. Settings and evidence are retained.")
    print("Y   Ubuntu packages and MEGALODON. APT may restart services. Review its final list.")
    print("    Also check local tools and optionally refresh existing Qwen tags.")
    print("A   MEGALODON only. Skip system packages and model changes.")
    print("Both options check GitHub. Only sudo in this terminal may ask for your system password.")
    choice = input("Continue [y/a, Enter cancels]? ").strip().lower()
    if choice not in {"y", "a"}:
        print("Cancelled. Nothing changed.")
        return 0
    print("\n[1/4]  Check GitHub revision and package tests", flush=True)
    commit = _tested_main(manifest.get("installed_at"))
    if commit:
        local_install._require_venv_support()
        print(f"Proposed desktop update: {commit} from {PROJECT_URL}")
        print("The package build may download build requirements.")
        if input(f"Install reviewed revision {commit[:12]}? [y/N] ").strip().lower() != "y":
            print("Cancelled before any changes.")
            return 0
    print("\n[2/4]  Ubuntu and supporting packages", flush=True)
    if choice == "y":
        ubuntu_update.upgrade_packages()
        print("APT checks passed. Package changes are independent of the desktop update.")
    else:
        print("Skipped by choice.")
    print("\n[3/4]  MEGALODON desktop", flush=True)
    if commit:
        _apply(paths, manifest, "update", commit)
    else:
        print("No newer tested revision offered. Desktop unchanged.")
    code, report = local_install.status(paths)
    if code:
        raise local_install.InstallError("Desktop needs attention. Review megalodon-manage status.")
    print(f"Desktop ready · {report['selected_release']}")
    print("\n[4/4]  Supporting software and local AI")
    if choice == "a":
        print("Skipped in app-only mode.")
    elif not ubuntu_checks.verify_and_offer_models():
        return 2
    print("Desktop check complete. Reopen MEGALODON to use the selected release.")
    return 0


def _apply(paths, manifest, action, commit):
    execution_boundary.require_effects_allowed()
    if action not in {"update", "uninstall"}:
        raise local_install.InstallError("unsupported desktop change")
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
