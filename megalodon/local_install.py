"""User-scoped Linux desktop installation for the local MEGALODON HUD.

The installer owns only its private application directories and named desktop
artifacts. It never creates telemetry, starts sensors, enables login startup, or
uses elevated privileges.
"""

from __future__ import annotations

import argparse
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
try:
    import fcntl
except ImportError:  # The Windows synthetic core imports the HUD, not the Linux installer.
    fcntl = None
import getpass
import hashlib
import hmac
from importlib import resources
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import shutil
import sqlite3
import stat
import subprocess
import tempfile
import sys
import tomllib
import warnings
from typing import Mapping

from . import __version__, execution_boundary
from .config import load_settings
from .hud_password import PasswordVerifier, _password_bytes


MANIFEST_SCHEMA = "megalodon-local-install-v1"
MAX_MANIFEST_BYTES = 64 * 1024
MAX_RETAINED_RELEASES = 40
MAX_SETTINGS_BYTES = 64 * 1024
RELEASE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,95}\Z")
DIGEST = re.compile(r"[0-9a-f]{64}\Z")
ALLOWED_PIP_ENV = frozenset({
    "PIP_INDEX_URL", "PIP_EXTRA_INDEX_URL", "PIP_FIND_LINKS", "PIP_NO_INDEX",
    "PIP_TRUSTED_HOST", "PIP_CERT", "PIP_CLIENT_CERT", "PIP_PROXY",
    "PIP_TIMEOUT", "PIP_RETRIES",
})


class InstallError(ValueError):
    """The requested local installation operation was refused safely."""


@dataclass(frozen=True)
class InstallPaths:
    app: Path
    releases: Path
    current: Path
    manifest: Path
    data: Path
    config: Path
    settings: Path
    hud_password: Path
    hud_launcher: Path
    manager_launcher: Path
    desktop_entry: Path
    icon: Path

    @property
    def command_launcher(self) -> Path:
        """The terminal `megalodon` command, beside the other managed launchers."""
        return self.hud_launcher.parent / "megalodon"


# The terminal command is managed only where the installer created it: an
# existing `megalodon` in the launcher folder (a user alias script, a pip
# --user install) stays the user's, and manifests from before it existed load.
CORE_ARTIFACTS = ("hud_launcher", "manager_launcher", "desktop_entry", "icon")
COMMAND_ARTIFACT = "command_launcher"


def _clean_absolute(value: str, name: str) -> Path:
    if not value or len(value) > 4096 or any(ord(char) < 32 for char in value):
        raise InstallError(f"{name} must be a non-empty absolute path")
    path = Path(value)
    if not path.is_absolute():
        raise InstallError(f"{name} must be an absolute path")
    return path


def install_paths(environment: Mapping[str, str] | None = None) -> InstallPaths:
    env = os.environ if environment is None else environment
    home = _clean_absolute(env.get("HOME", str(Path.home())), "HOME")
    data_home = _clean_absolute(
        env.get("XDG_DATA_HOME", str(home / ".local" / "share")),
        "XDG_DATA_HOME",
    )
    config_home = _clean_absolute(
        env.get("XDG_CONFIG_HOME", str(home / ".config")),
        "XDG_CONFIG_HOME",
    )
    app = data_home / "megalodon"
    return InstallPaths(
        app=app,
        releases=app / "releases",
        current=app / "current",
        manifest=app / "install.json",
        data=app / "data",
        config=config_home / "megalodon",
        settings=config_home / "megalodon" / "settings.toml",
        hud_password=config_home / "megalodon" / "hud-password.json",
        hud_launcher=home / ".local" / "bin" / "megalodon-hud",
        manager_launcher=home / ".local" / "bin" / "megalodon-manage",
        desktop_entry=data_home / "applications" / "megalodon.desktop",
        icon=data_home / "icons" / "hicolor" / "scalable" / "apps" / "megalodon.svg",
    )


def _require_supported_user() -> None:
    if sys.platform != "linux" or os.name != "posix":
        raise InstallError("the desktop installer currently supports Linux only")
    if not hasattr(os, "geteuid") or os.geteuid() == 0:
        raise InstallError("run this installer as your ordinary user, not root or sudo")


def _validate_directory_chain(path: Path) -> None:
    """Require trusted, non-substitutable existing ancestors for a write path."""
    current = Path(path.anchor)
    for part in path.parts[1:]:
        current /= part
        if not os.path.lexists(current):
            return
        info = current.lstat()
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise InstallError(f"installation directory ancestry is unsafe: {current}")
        if info.st_uid not in {0, os.geteuid()}:
            raise InstallError(f"installation directory ancestry has an untrusted owner: {current}")
        writable = stat.S_IMODE(info.st_mode) & 0o022
        if writable and not (info.st_mode & stat.S_ISVTX):
            raise InstallError(f"installation directory ancestry is group- or world-writable: {current}")


def _create_directory_chain(path: Path, final_mode: int) -> None:
    missing: list[Path] = []
    current = path
    while not os.path.lexists(current):
        missing.append(current)
        if current == current.parent:
            break
        current = current.parent
    _validate_directory_chain(current)
    for directory in reversed(missing):
        mode = final_mode if directory == path else 0o755
        try:
            directory.mkdir(mode=mode)
            directory.chmod(mode)
        except FileExistsError:
            pass
        _validate_directory_chain(directory)


def _owned_directory(path: Path, *, private: bool) -> None:
    _validate_directory_chain(path.parent)
    try:
        info = path.lstat()
    except FileNotFoundError:
        _create_directory_chain(path, 0o700 if private else 0o755)
        info = path.lstat()
    _validate_directory_chain(path)
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise InstallError(f"installation directory is not a real directory: {path}")
    if info.st_uid != os.geteuid():
        raise InstallError(f"installation directory is not owned by this user: {path}")
    if private and stat.S_IMODE(info.st_mode) & 0o077:
        raise InstallError(f"private installation directory has broad permissions: {path}")
    if not private and stat.S_IMODE(info.st_mode) & 0o022:
        raise InstallError(f"public installation directory is group- or world-writable: {path}")


def _regular_owned_file(path: Path, *, maximum: int | None = None) -> bytes:
    try:
        info = path.lstat()
    except FileNotFoundError as exc:
        raise InstallError(f"required installation file is missing: {path}") from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid():
        raise InstallError(f"installation file is unsafe: {path}")
    if info.st_nlink != 1:
        raise InstallError(f"installation file must have one link: {path}")
    if maximum is not None and info.st_size > maximum:
        raise InstallError(f"installation file exceeds its size limit: {path}")
    try:
        return path.read_bytes()
    except OSError as exc:
        raise InstallError(f"installation file could not be read: {path}") from exc


def _digest(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _pairs(values: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in values:
        if key in result:
            raise InstallError("installation manifest contains a duplicate key")
        result[key] = value
    return result


def _artifact_paths(paths: InstallPaths) -> dict[str, Path]:
    return {
        "hud_launcher": paths.hud_launcher,
        "manager_launcher": paths.manager_launcher,
        "desktop_entry": paths.desktop_entry,
        "icon": paths.icon,
        COMMAND_ARTIFACT: paths.command_launcher,
    }


def _artifact_modes() -> dict[str, int]:
    return {
        "hud_launcher": 0o755,
        "manager_launcher": 0o755,
        "desktop_entry": 0o644,
        "icon": 0o644,
        COMMAND_ARTIFACT: 0o755,
    }


def _managed_paths(paths: InstallPaths, manifest: dict[str, object]) -> dict[str, Path]:
    """The artifacts this manifest records: the core four, plus the command when it was created here."""
    recorded = manifest["artifacts"]
    return {name: path for name, path in _artifact_paths(paths).items() if name in recorded}


def _load_manifest(paths: InstallPaths) -> dict[str, object] | None:
    if not os.path.lexists(paths.manifest):
        return None
    raw = _regular_owned_file(paths.manifest, maximum=MAX_MANIFEST_BYTES)
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs)
    except (ValueError, RecursionError) as exc:      # ValueError: also a whole number past 4300 digits
        raise InstallError("installation manifest is invalid") from exc
    expected = {
        "schema", "active_release", "previous_release", "version", "installed_at",
        "source", "artifacts", "releases",
    }
    if not isinstance(value, dict) or set(value) != expected or value["schema"] != MANIFEST_SCHEMA:
        raise InstallError("installation manifest has an unsupported shape")
    active = value["active_release"]
    previous = value["previous_release"]
    if not isinstance(active, str) or RELEASE_ID.fullmatch(active) is None:
        raise InstallError("installation manifest has an invalid active release")
    if previous is not None and (not isinstance(previous, str) or RELEASE_ID.fullmatch(previous) is None):
        raise InstallError("installation manifest has an invalid previous release")
    if not isinstance(value["version"], str) or not value["version"]:
        raise InstallError("installation manifest has an invalid version")
    source = value["source"]
    if (
        not isinstance(source, dict)
        or set(source) != {"kind", "pyproject_sha256"}
        or source["kind"] != "local_checkout"
        or not isinstance(source["pyproject_sha256"], str)
        or DIGEST.fullmatch(source["pyproject_sha256"]) is None
    ):
        raise InstallError("installation manifest has an invalid source receipt")
    artifacts = value["artifacts"]
    expected_paths = _artifact_paths(paths)
    if not isinstance(artifacts, dict) or set(artifacts) not in (
        set(CORE_ARTIFACTS), {*CORE_ARTIFACTS, COMMAND_ARTIFACT}
    ):
        raise InstallError("installation manifest has an invalid artifact set")
    for name in artifacts:
        expected_path = expected_paths[name]
        item = artifacts[name]
        if (
            not isinstance(item, dict)
            or set(item) != {"path", "sha256"}
            or item["path"] != str(expected_path)
            or not isinstance(item["sha256"], str)
            or DIGEST.fullmatch(item["sha256"]) is None
        ):
            raise InstallError("installation manifest has invalid artifact metadata")
    releases = value["releases"]
    if not isinstance(releases, list) or not 1 <= len(releases) <= MAX_RETAINED_RELEASES:
        raise InstallError("installation manifest has an invalid release list")
    release_ids: set[str] = set()
    for item in releases:
        if not isinstance(item, dict) or set(item) != {"id", "version", "installed_at"}:
            raise InstallError("installation manifest has invalid release metadata")
        release_id = item["id"]
        if (
            not isinstance(release_id, str)
            or RELEASE_ID.fullmatch(release_id) is None
            or release_id in release_ids
            or not isinstance(item["version"], str)
            or not isinstance(item["installed_at"], str)
        ):
            raise InstallError("installation manifest has invalid release metadata")
        release_ids.add(release_id)
    if active not in release_ids or (previous is not None and previous not in release_ids):
        raise InstallError("installation manifest release selection is inconsistent")
    return value


def _atomic_write(path: Path, value: bytes, mode: int) -> None:
    temporary = path.parent / f".{path.name}.tmp-{os.getpid()}-{secrets.token_hex(4)}"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = os.open(temporary, flags, mode)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            descriptor = -1
            handle.write(value)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary, mode)
        os.replace(temporary, path)
    finally:
        if descriptor >= 0:
            os.close(descriptor)
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass


def _guard_artifact(path: Path, expected_digest: str | None, expected_mode: int) -> bytes | None:
    if not os.path.lexists(path):
        return None
    raw = _regular_owned_file(path, maximum=MAX_MANIFEST_BYTES)
    if expected_digest is None:
        raise InstallError(f"an untracked file already uses an installer path: {path}")
    if _digest(raw) != expected_digest:
        raise InstallError(f"an installed artifact was modified; preserve and review it first: {path}")
    if stat.S_IMODE(path.lstat().st_mode) != expected_mode:
        raise InstallError(f"an installed artifact mode was modified; preserve and review it first: {path}")
    return raw


def _validated_source(source: Path) -> tuple[Path, bytes]:
    try:
        resolved = source.resolve(strict=True)
    except OSError as exc:
        raise InstallError("the reviewed source directory is unavailable") from exc
    if not resolved.is_dir():
        raise InstallError("the reviewed source must be a directory")
    pyproject = resolved / "pyproject.toml"
    raw = _regular_owned_file(pyproject, maximum=MAX_MANIFEST_BYTES)
    try:
        project = tomllib.loads(raw.decode("utf-8")).get("project", {})
    # ValueError: a decoding error, and a whole number past 4300 digits, which Python will not turn into an int.
    except (ValueError, RecursionError) as exc:
        raise InstallError("the source pyproject is invalid") from exc
    if not isinstance(project, dict) or project.get("name") != "megalodon-defense":
        raise InstallError("the source is not the MEGALODON package")
    if not (resolved / "megalodon" / "__init__.py").is_file():
        raise InstallError("the source package is incomplete")
    return resolved, raw


def _subprocess_environment(environment: Mapping[str, str] | None = None) -> dict[str, str]:
    source = os.environ if environment is None else environment
    clean = {
        key: value for key, value in source.items()
        if not key.startswith("PIP_") or key in ALLOWED_PIP_ENV
    }
    for key in ("PYTHONHOME", "PYTHONPATH", "PYTHONUSERBASE", "VIRTUAL_ENV"):
        clean.pop(key, None)
    clean["PIP_CONFIG_FILE"] = os.devnull
    clean["PIP_DISABLE_PIP_VERSION_CHECK"] = "1"
    clean["PIP_NO_CACHE_DIR"] = "1"
    clean["PYTHONNOUSERSITE"] = "1"
    return clean


def _run(command: list[str], *, capture: bool = False) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            command,
            check=False,
            text=True,
            capture_output=capture,
            timeout=600,
            env=_subprocess_environment(),
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise InstallError("the package installation command could not complete") from exc


def _release_id() -> str:
    version = re.sub(r"[^A-Za-z0-9._-]", "-", __version__)[:32] or "unknown"
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return f"{version}-{stamp}-{secrets.token_hex(4)}"


def _create_release(paths: InstallPaths, source: Path) -> tuple[str, dict[str, str]]:
    from .build_identity import package_digest
    from .install_lifecycle import selected_extras
    expected_digest = package_digest(source / 'megalodon')
    extras = selected_extras(paths)
    release_id = _release_id()
    release = paths.releases / release_id
    release.mkdir(mode=0o700)
    try:
        venv = release / "venv"
        if _run([sys.executable, "-I", "-m", "venv", str(venv)]).returncode != 0:
            raise InstallError("Python could not create the private application environment")
        python = venv / "bin" / "python"
        # setuptools may reuse source/build/lib, including deleted modules.
        # A fresh private build input prevents ignored artifacts entering the
        # release. The package digest below still binds it to reviewed source.
        with tempfile.TemporaryDirectory(prefix='build-source-',dir=release) as temporary:
            clean_source = Path(temporary)
            # Build the desktop wheel from pyproject package data. MANIFEST.in
            # also selects repository-only files for source distributions.
            for name in ("pyproject.toml", "README.md", "LICENSE", "LICENSES/CC0-1.0.txt"):
                if (source / name).is_file():
                    target = clean_source / name
                    target.parent.mkdir(exist_ok=True)
                    shutil.copyfile(source / name, target)
            shutil.copytree(source / "megalodon", clean_source / "megalodon",
                            ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
            if _run([
                str(python), "-I", "-m", "pip", "install", "--disable-pip-version-check",
                str(clean_source) + '[' + ','.join(extras) + ']',
            ]).returncode != 0:
                raise InstallError(
                    "MEGALODON could not be installed; review the network and Python build-tool output above"
                )
        smoke = _run([
            str(python), "-I", "-c",
            "import json,megalodon,pathlib,sys;"
            "p=pathlib.Path(megalodon.__file__).resolve();"
            "root=pathlib.Path(sys.prefix).resolve();"
            "from megalodon.build_identity import PACKAGE_DIGEST;"
            "print(json.dumps({'version':megalodon.__version__,'inside':p.is_relative_to(root),'package_sha256':PACKAGE_DIGEST}))",
        ], capture=True)
        if smoke.returncode != 0:
            raise InstallError("the installed application did not pass its import check")
        try:
            receipt = json.loads(smoke.stdout)
        except json.JSONDecodeError as exc:
            raise InstallError("the installed application returned an invalid import receipt") from exc
        if receipt != {"version": __version__, "inside": True, "package_sha256": expected_digest}:
            raise InstallError("the installed package identity did not match this reviewed source")
        _atomic_write(release / 'release.json', json.dumps(dict(schema='megalodon-release-v1',
            package_sha256=expected_digest, extras=extras,source_path=str(source)), sort_keys=True).encode(), 0o600)
        return release_id, {
            "id": release_id,
            "version": __version__,
            "installed_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }
    except BaseException:
        # Includes Ctrl-C during the long package build: an unlisted release
        # directory would otherwise outlive every repair and uninstall.
        shutil.rmtree(release, ignore_errors=True)
        raise


def _toml_string(value: str) -> str:
    return json.dumps(value, ensure_ascii=True)


def _default_settings(paths: InstallPaths) -> bytes:
    return (
        "# Created by the MEGALODON user installer. Review before editing.\n"
        "[app]\n"
        f"db_path = {_toml_string(str(paths.data / 'megalodon.db'))}\n\n"
        "[blocking]\n"
        "enabled = false\n"
        "dry_run = true\n"
        "auto_block = false\n\n"
        "[dashboard]\n"
        'host = "127.0.0.1"\n'
        "port = 8797\n"
        "tool_management = true\n"
    ).encode("utf-8")


def _initialize_audit(paths: InstallPaths) -> None:
    """Publish a complete empty default store without opening an existing file for writing."""
    execution_boundary.require_effects_allowed()
    from .storage import DashboardStore, Store

    target = paths.data / "megalodon.db"
    try:
        settings = load_settings(paths.settings)
        if settings.db_path != target:
            return
        if os.path.lexists(target):
            # An uninstall can leave evidence behind. Validate it read-only.
            with DashboardStore(target):
                return
        with tempfile.TemporaryDirectory(dir=paths.data, prefix=".audit-") as staging:
            candidate = Path(staging) / target.name
            with Store(candidate, max_database_bytes=settings.storage.max_database_bytes):
                pass
            with DashboardStore(candidate) as reader:
                if any(reader.summary().values()):
                    raise InstallError("new audit store was not empty")
            wal = Path(str(candidate) + "-wal")
            if wal.exists() and wal.stat().st_size:
                raise InstallError("new audit database still has pending WAL data")
            for suffix in ("-journal", "-wal", "-shm"):
                if os.path.lexists(Path(str(target) + suffix)):
                    raise InstallError("audit sidecar found without a database; preserve it for review")
            # Same filesystem, atomic create-only publication. Never replace a racing writer.
            os.link(candidate, target, follow_symlinks=False)
            candidate.unlink()
    except InstallError:
        raise
    except (OSError, sqlite3.Error, ValueError) as exc:
        raise InstallError("audit database initialization failed; preserve existing data and review storage") from exc


def _ensure_settings(paths: InstallPaths) -> None:
    if not os.path.lexists(paths.settings):
        _atomic_write(paths.settings, _default_settings(paths), 0o600)
    _validate_settings(paths)


def _validate_settings(paths: InstallPaths) -> None:
    raw = _regular_owned_file(paths.settings, maximum=MAX_SETTINGS_BYTES)
    if paths.settings.stat().st_mode & 0o022:
        raise InstallError("installed settings must not be group- or world-writable")
    try:
        load_settings(paths.settings)
    except (OSError, ValueError) as exc:
        raise InstallError("installed settings are invalid; preserve and review them") from exc
    if not raw:
        raise InstallError("installed settings are empty")


def load_hud_password_verifier(paths: InstallPaths | None = None) -> PasswordVerifier | None:
    """Read a private verifier; malformed or unsafe state never enables random fallback."""
    execution_boundary.require_effects_allowed()
    selected = install_paths() if paths is None else paths
    if os.path.lexists(selected.config):
        _owned_directory(selected.config, private=True)
    if not os.path.lexists(selected.hud_password):
        return None
    raw = _regular_owned_file(selected.hud_password, maximum=512)
    if stat.S_IMODE(selected.hud_password.lstat().st_mode) != 0o600:
        raise InstallError("HUD password file must be owner-only (mode 0600)")
    try:
        record = json.loads(raw.decode("ascii"), object_pairs_hook=_pairs)
        return PasswordVerifier.from_record(record)
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise InstallError("HUD password file is invalid; preserve and review it") from exc


def set_hud_password(password: str, paths: InstallPaths | None = None) -> None:
    """Persist only a salted verifier in the user's private configuration directory."""
    execution_boundary.require_effects_allowed()
    _require_supported_user()
    selected = install_paths() if paths is None else paths
    _owned_directory(selected.config, private=True)
    load_hud_password_verifier(selected)  # Refuse unsafe existing state.
    verifier = PasswordVerifier.from_password(password)
    raw = (json.dumps(verifier.record(), sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")
    _atomic_write(selected.hud_password, raw, 0o600)


def clear_hud_password(paths: InstallPaths | None = None) -> None:
    """Remove the reusable password for opt-in sign-in launches."""
    execution_boundary.require_effects_allowed()
    _require_supported_user()
    selected = install_paths() if paths is None else paths
    if load_hud_password_verifier(selected) is not None:
        selected.hud_password.unlink()


def _desktop_exec(path: Path) -> str:
    value = str(path)
    # Desktop Entry strings consume one backslash layer before the Exec parser.
    # The file therefore needs two backslashes before Exec-reserved characters
    # and four for a literal path backslash.
    escaped = value.replace("\\", "\\\\\\\\")
    escaped = escaped.replace('"', '\\\\"').replace("`", "\\\\`").replace("$", "\\\\$")
    escaped = escaped.replace("%", "%%")
    return f'"{escaped}"'


def _artifact_contents(paths: InstallPaths) -> dict[str, bytes]:
    python = paths.current / "venv" / "bin" / "python"
    hud = (
        "#!/bin/sh\nset -eu\n"
        "export MEGALODON_INSTALL_MODE=desktop\n"
        f"export MEGALODON_LAUNCHER_PATH={shlex.quote(str(paths.hud_launcher))}\n"
        'if [ "$#" -eq 0 ] && command -v systemctl >/dev/null 2>&1; then\n'
        '  if systemctl --user is-active --quiet megalodon-hud.service || '
        f"{shlex.quote(str(python))} -I -m megalodon.hud_autostart start; then\n"
        f"    exec {shlex.quote(str(python))} -I -m megalodon.hud_reopen {shlex.quote(str(paths.settings))}\n"
        "  fi\n"
        "fi\n"
        f"exec {shlex.quote(str(python))} -I -m megalodon hud --config "
        f"{shlex.quote(str(paths.settings))} --open-browser \"$@\"\n"
    ).encode("utf-8")
    manager = (
        "#!/bin/sh\nset -eu\n"
        f"exec {shlex.quote(str(python))} -I -m megalodon.local_install \"$@\"\n"
    ).encode("utf-8")
    # Follows the active-release selector, so updates and rollbacks need no change here.
    command = (
        "#!/bin/sh\nset -eu\n"
        f"exec {shlex.quote(str(python))} -I -m megalodon \"$@\"\n"
    ).encode("utf-8")
    desktop = (
        "[Desktop Entry]\n"
        "Type=Application\n"
        "Version=1.0\n"
        "Name=MEGALODON\n"
        "GenericName=Local network evidence viewer\n"
        "Comment=Open MEGALODON local telemetry and defense workspace\n"
        f"Exec={_desktop_exec(paths.hud_launcher)}\n"
        "Icon=megalodon\n"
        "Terminal=true\n"
        "Categories=System;Security;\n"
        "Keywords=network;security;evidence;local;\n"
        "StartupNotify=false\n"
        "Actions=Update;Uninstall;\n"
        "\n[Desktop Action Update]\n"
        "Name=Update\n"
        f"Exec={_desktop_exec(paths.manager_launcher)} maintenance update --from-menu\n"
        "\n[Desktop Action Uninstall]\n"
        "Name=Uninstall\n"
        f"Exec={_desktop_exec(paths.manager_launcher)} maintenance uninstall --from-menu\n"
    ).encode("utf-8")
    icon = resources.files("megalodon.assets").joinpath("megalodon.svg").read_bytes()
    return {
        "hud_launcher": hud,
        "manager_launcher": manager,
        "desktop_entry": desktop,
        "icon": icon,
        COMMAND_ARTIFACT: command,
    }


def _prepare_directories(paths: InstallPaths) -> None:
    _owned_directory(paths.app, private=True)
    _owned_directory(paths.releases, private=True)
    _owned_directory(paths.data, private=True)
    _owned_directory(paths.config, private=True)
    for parent in {
        paths.hud_launcher.parent,
        paths.desktop_entry.parent,
        paths.icon.parent,
    }:
        _owned_directory(parent, private=False)


@contextmanager
def _mutation_lock(paths: InstallPaths):
    if fcntl is None:
        raise InstallError("installation maintenance requires Linux")
    lock_path = paths.app / ".install.lock"
    flags = os.O_RDWR | os.O_CREAT
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(lock_path, flags, 0o600)
    except OSError as exc:
        raise InstallError("the installation maintenance lock is unavailable") from exc
    locked = False
    try:
        info = os.fstat(descriptor)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or info.st_nlink != 1
            or stat.S_IMODE(info.st_mode) & 0o077
        ):
            raise InstallError("the installation maintenance lock is unsafe")
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise InstallError("another installation maintenance action is already running") from exc
        locked = True
        yield
    finally:
        if locked:
            fcntl.flock(descriptor, fcntl.LOCK_UN)
        os.close(descriptor)


def _current_target(paths: InstallPaths) -> Path | None:
    if not os.path.lexists(paths.current):
        return None
    try:
        info = paths.current.lstat()
        if not stat.S_ISLNK(info.st_mode):
            raise InstallError("the active-release selector is not an installer symlink")
        target = Path(os.readlink(paths.current))
    except OSError as exc:
        raise InstallError("the active-release selector could not be read") from exc
    if not target.is_absolute():
        target = paths.current.parent / target
    return target


def _expected_release(paths: InstallPaths, release_id: str) -> Path:
    if RELEASE_ID.fullmatch(release_id) is None:
        raise InstallError("release identity is invalid")
    return paths.releases / release_id


def _activate(paths: InstallPaths, release_id: str, manifest: dict[str, object] | None) -> Path | None:
    old = _current_target(paths)
    if manifest is None:
        if old is not None:
            raise InstallError("an untracked active-release selector already exists")
    elif old != _expected_release(paths, str(manifest["active_release"])):
        raise InstallError("the active-release selector does not match the manifest")
    temporary = paths.app / f".current.tmp-{os.getpid()}-{secrets.token_hex(4)}"
    os.symlink(_expected_release(paths, release_id), temporary)
    try:
        os.replace(temporary, paths.current)
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass
    return old


def _restore_active(paths: InstallPaths, old: Path | None) -> None:
    temporary = paths.app / f".current.restore-{os.getpid()}-{secrets.token_hex(4)}"
    if old is None:
        try:
            paths.current.unlink()
        except FileNotFoundError:
            pass
        return
    os.symlink(old, temporary)
    try:
        os.replace(temporary, paths.current)
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass


def _require_venv_support() -> None:
    # Match the isolated interpreter used to build the release. Import only.
    probe = _run([sys.executable, "-IB", "-c", "import venv, ensurepip"], capture=True)
    if probe.returncode:
        raise InstallError(
            f"Python {sys.version_info.major}.{sys.version_info.minor} could not import venv and ensurepip. "
            "On Debian or Ubuntu, install python3-venv for the system Python or the matching "
            "versioned venv package. To select another Python 3.11+, set MEGALODON_PYTHON "
            "to its absolute path and retry scripts/install-local.sh install."
        )


def install(source: Path, paths: InstallPaths | None = None, *, inspect_protected=False) -> dict[str, object]:
    execution_boundary.require_effects_allowed()
    _require_supported_user()
    selected = install_paths() if paths is None else paths
    source, pyproject = _validated_source(source)
    _require_venv_support()
    _prepare_directories(selected)
    with _mutation_lock(selected):
        return _install_selected(source, pyproject, selected, inspect_protected=inspect_protected)


def _install_selected(source: Path, pyproject: bytes, selected: InstallPaths, *, inspect_protected=False) -> dict[str, object]:
    from .install_lifecycle import service_running, service_action, verify_running, retire_releases
    existing = _load_manifest(selected)
    if existing is not None and len(existing["releases"]) >= MAX_RETAINED_RELEASES:
        existing = retire_releases(selected, existing)
        if len(existing['releases']) >= MAX_RETAINED_RELEASES and inspect_protected:
            from .release_inspection import authorize
            authorize()
            existing = retire_releases(selected, existing, inspect_protected=True)
        if len(existing['releases']) >= MAX_RETAINED_RELEASES:
            raise InstallError("Retained-release limit reached; old releases are in use or process access is uncertain. For protected process checks, see Start-MEGALODON.sh --help")
    previous_bytes: dict[str, bytes | None] = {}
    modes = _artifact_modes()
    targets = _artifact_paths(selected)
    recorded = {} if existing is None else existing["artifacts"]
    if COMMAND_ARTIFACT not in recorded and os.path.lexists(targets[COMMAND_ARTIFACT]):
        # Someone else's `megalodon` already lives here; leave it and manage the rest.
        del targets[COMMAND_ARTIFACT]
    for name, path in targets.items():
        expected = str(recorded[name]["sha256"]) if name in recorded else None
        previous_bytes[name] = _guard_artifact(path, expected, modes[name])
    _ensure_settings(selected)
    was_running = service_running(selected) if existing else False
    previous_manifest = selected.manifest.read_bytes() if existing else None
    release_id, release = _create_release(selected, source)
    contents = _artifact_contents(selected)
    old_target: Path | None = None
    activated = False
    try:
        if existing is None:
            _initialize_audit(selected)
        if was_running:
            service_action('stop')
        for name, path in targets.items():
            _atomic_write(path, contents[name], modes[name])
        old_target = _activate(selected, release_id, existing)
        activated = True
        releases = [] if existing is None else list(existing["releases"])
        releases.append(release)
        manifest = {
            "schema": MANIFEST_SCHEMA,
            "active_release": release_id,
            "previous_release": None if existing is None else existing["active_release"],
            "version": __version__,
            "installed_at": release["installed_at"],
            "source": {"kind": "local_checkout", "pyproject_sha256": _digest(pyproject)},
            "artifacts": {
                name: {"path": str(path), "sha256": _digest(contents[name])}
                for name, path in targets.items()
            },
            "releases": releases,
        }
        _atomic_write(
            selected.manifest,
            (json.dumps(manifest, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8"),
            0o600,
        )
        if was_running:
            service_action('start')
            identity = json.loads(_regular_owned_file(selected.releases / release_id / 'release.json', maximum=4096))
            verify_running(selected, identity['package_sha256'])
    except BaseException:
        # Ctrl-C during the stop, swap or manifest write must roll back too;
        # otherwise the selector and manifest disagree and repair refuses.
        if was_running and activated:
            # Never remove code from a process whose stop could not be confirmed.
            service_action('stop')
        if activated:
            _restore_active(selected, old_target)
        for name, path in targets.items():
            prior = previous_bytes[name]
            if prior is None:
                try:
                    path.unlink()
                except FileNotFoundError:
                    pass
            else:
                _atomic_write(path, prior, modes[name])
        if previous_manifest is not None and selected.manifest.read_bytes() != previous_manifest:
            _atomic_write(selected.manifest, previous_manifest, 0o600)
        elif previous_manifest is None and selected.manifest.exists():
            selected.manifest.unlink()
        # The selector no longer names the new release; remove it before a
        # restart that can fail, so no unlisted release is left behind.
        shutil.rmtree(_expected_release(selected, release_id), ignore_errors=True)
        if was_running:
            service_action('start')
        raise
    try:
        return retire_releases(selected, manifest)
    except (OSError, InstallError):
        # Installation is already verified. Keep older releases if their safe
        # retirement cannot be established; retry on the next upgrade.
        return manifest


def _artifact_health(paths: InstallPaths, manifest: dict[str, object]) -> dict[str, str]:
    result: dict[str, str] = {}
    modes = _artifact_modes()
    for name, path in _managed_paths(paths, manifest).items():
        if not os.path.lexists(path):
            result[name] = "missing"
            continue
        try:
            raw = _regular_owned_file(path, maximum=MAX_MANIFEST_BYTES)
        except InstallError:
            result[name] = "unsafe"
            continue
        result[name] = "ready" if (
            _digest(raw) == manifest["artifacts"][name]["sha256"]
            and stat.S_IMODE(path.lstat().st_mode) == modes[name]
        ) else "modified"
    return result


def status(paths: InstallPaths | None = None) -> tuple[int, dict[str, object]]:
    execution_boundary.require_effects_allowed()
    _require_supported_user()
    selected = install_paths() if paths is None else paths
    manifest = _load_manifest(selected)
    if manifest is None:
        return 1, {"schema": "megalodon-local-status-v1", "status": "not_installed"}
    artifacts = _artifact_health(selected, manifest)
    expected = _expected_release(selected, str(manifest["active_release"]))
    try:
        current = _current_target(selected)
    except InstallError:
        current = None
    python = expected / "venv" / "bin" / "python"
    release_ready = current == expected and python.is_file() and os.access(python, os.X_OK)
    settings_ready = False
    try:
        _validate_settings(selected)
        settings_ready = True
    except InstallError:
        pass
    ready = release_ready and settings_ready and set(artifacts.values()) == {"ready"}
    receipt = {
        "schema": "megalodon-local-status-v1",
        "status": "ready" if ready else "needs_repair",
        "version": manifest["version"],
        "selected_release": manifest["active_release"],
        "release": "ready" if release_ready else "needs_attention",
        "settings": "ready" if settings_ready else "needs_attention",
        "artifacts": artifacts,
        "data": "preserved" if selected.data.is_dir() else "needs_attention",
    }
    return (0 if ready else 2), receipt


def repair(paths: InstallPaths | None = None) -> dict[str, object]:
    execution_boundary.require_effects_allowed()
    _require_supported_user()
    selected = install_paths() if paths is None else paths
    _prepare_directories(selected)
    with _mutation_lock(selected):
        return _repair_selected(selected)


def _repair_selected(selected: InstallPaths) -> dict[str, object]:
    manifest = _load_manifest(selected)
    if manifest is None:
        raise InstallError("MEGALODON is not installed for this user")
    expected = _expected_release(selected, str(manifest["active_release"]))
    python = expected / "venv" / "bin" / "python"
    if not python.is_file() or not os.access(python, os.X_OK):
        raise InstallError("the active application release is incomplete; reinstall from a reviewed checkout")
    current = _current_target(selected)
    if current is not None and current != expected:
        raise InstallError("the active-release selector was modified")
    health = _artifact_health(selected, manifest)
    if any(value in {"modified", "unsafe"} for value in health.values()):
        raise InstallError("an installed artifact was modified; preserve and review it before repair")
    contents = _artifact_contents(selected)
    managed = _managed_paths(selected, manifest)
    for name in managed:
        if _digest(contents[name]) != manifest["artifacts"][name]["sha256"]:
            raise InstallError("this manager version cannot safely rewrite the installed artifacts")
    _ensure_settings(selected)
    for name, path in managed.items():
        if health[name] == "missing":
            _atomic_write(path, contents[name], _artifact_modes()[name])
    if current is None:
        _activate(selected, str(manifest["active_release"]), None)
    code, receipt = status(selected)
    if code != 0:
        raise InstallError("the installation still needs attention after repair")
    return receipt


def uninstall(paths: InstallPaths | None = None) -> dict[str, object]:
    execution_boundary.require_effects_allowed()
    _require_supported_user()
    selected = install_paths() if paths is None else paths
    if not os.path.lexists(selected.manifest):
        return {"schema": "megalodon-local-uninstall-v1", "status": "not_installed", "data": "preserved"}
    _owned_directory(selected.app, private=True)
    with _mutation_lock(selected):
        return _uninstall_selected(selected)


def _uninstall_selected(selected: InstallPaths) -> dict[str, object]:
    manifest = _load_manifest(selected)
    if manifest is None:
        return {"schema": "megalodon-local-uninstall-v1", "status": "not_installed", "data": "preserved"}
    health = _artifact_health(selected, manifest)
    if any(value not in {"ready", "missing"} for value in health.values()):
        raise InstallError("an installed artifact was modified; preserve and review it before uninstall")
    expected = _expected_release(selected, str(manifest["active_release"]))
    # A missing selector is an interrupted uninstall: it removes the selector
    # before the release trees and the manifest, so a retry must finish it.
    if _current_target(selected) not in {expected, None}:
        raise InstallError("the active-release selector does not match the installed manifest")
    release_paths = [_expected_release(selected, str(item["id"])) for item in manifest["releases"]]
    existing_releases: list[Path] = []
    for release in release_paths:
        if os.path.lexists(release):
            info = release.lstat()
            if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid():
                raise InstallError("an installed release directory is unsafe")
            existing_releases.append(release)
    # Complete the existing artifact/selector/release-directory preflight before
    # stopping the HUD. A refused uninstall must not disable a valid service.
    from . import hud_autostart
    hud_autostart.disable(selected)
    try:
        for name, path in _managed_paths(selected, manifest).items():
            if health[name] == "ready":
                path.unlink()
        if os.path.lexists(selected.current):
            selected.current.unlink()
        for release in existing_releases:
            shutil.rmtree(release)
        selected.manifest.unlink()
    except OSError as exc:
        raise InstallError(
            "uninstall stopped before it finished; run it again (from a reviewed checkout: "
            "./scripts/install-local.sh uninstall) to complete removal"
        ) from exc
    try:
        selected.releases.rmdir()
    except OSError:
        pass
    return {"schema": "megalodon-local-uninstall-v1", "status": "removed", "data": "preserved"}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="megalodon-manage",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Installed desktop examples (copy the full line):\n"
            '  "$HOME/.local/bin/megalodon-manage" status\n'
            '  "$HOME/.local/bin/megalodon-manage" maintenance update\n'
            "Typing install alone runs the Linux file utility."
        ),
        description="Install and maintain the local MEGALODON desktop launcher for this user.",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    install_parser = commands.add_parser("install", help="install from a reviewed checkout (requires --source)")
    install_parser.add_argument('--inspect-protected', action='store_true', help='allow read-only sudo checks at the retained-release limit')
    install_parser.add_argument("--source", type=Path, required=True)
    status_parser = commands.add_parser("status", help="check the installed release and desktop artifacts")
    status_parser.add_argument("--json", action="store_true", help="print the bounded status receipt as JSON")
    commands.add_parser("repair", help="restore missing managed launchers without changing data")
    commands.add_parser("uninstall", help="remove directly without prompting (preserves settings and data)")
    maintenance = commands.add_parser("maintenance", help="interactively update or remove this desktop installation")
    maintenance.add_argument("action", choices=("update", "ubuntu", "uninstall"),
                             help="ubuntu opens the guided system and desktop update")
    maintenance.add_argument("--from-menu", action="store_true", help="keep the terminal open after the result")
    password_parser = commands.add_parser("password", help="manage the local HUD sign-in password")
    password_commands = password_parser.add_subparsers(dest="password_command", required=True)
    password_commands.add_parser("set", help="privately enter a reusable HUD password")
    password_commands.add_parser("status", help="show whether a reusable password is configured")
    password_commands.add_parser("clear", help="restore random per-launch HUD passwords")
    return parser


def _on_path(folder: Path) -> bool:
    return any(entry and Path(entry) == folder for entry in os.environ.get("PATH", "").split(os.pathsep))


def main(argv: list[str] | None = None) -> int:
    try:
        execution_boundary.require_effects_allowed()
    except execution_boundary.Stage0Denied:
        print(execution_boundary.DENIAL, file=sys.stderr)
        return 2
    args = build_parser().parse_args(argv)
    try:
        if args.command == "maintenance":
            from .desktop_maintenance import run_interactive
            return run_interactive(args.action, from_menu=args.from_menu)
        if args.command == "install":
            result = install(args.source, inspect_protected=args.inspect_protected)
            print(f"MEGALODON {result['version']} is installed for this user.")
            print("Open MEGALODON from your application menu, or run megalodon-hud.")
            print("Use ~/.local/bin/megalodon-manage status to check the installation.")
            paths = install_paths()
            managed = result.get("artifacts")
            if not isinstance(managed, dict):
                pass
            elif COMMAND_ARTIFACT not in managed:
                print(f"An existing {paths.command_launcher} was left unchanged; MEGALODON did not add its own megalodon command.")
            elif not _on_path(paths.command_launcher.parent):
                print(f"Terminal commands: {paths.command_launcher.parent} is not on PATH in this shell. "
                      f"Sign out and back in, or run {paths.command_launcher} directly.")
            return 0
        if args.command == "status":
            code, result = status()
            if args.json:
                print(json.dumps(result, sort_keys=True, separators=(",", ":")))
            elif result["status"] == "not_installed":
                print("MEGALODON is not installed for this user.")
            else:
                print(f"MEGALODON desktop installation: {result['status']}")
                print(f"Version: {result['version']}")
                print(f"Selected release: {result['selected_release']}")
                print(f"Application release: {result['release']}; settings: {result['settings']}")
            return code
        if args.command == "repair":
            repair()
            print("MEGALODON launchers are ready. Data and settings were preserved.")
            return 0
        if args.command == "password":
            if args.password_command == "status":
                configured = load_hud_password_verifier() is not None
                print("Reusable HUD password is configured for --require-sign-in." if configured else "No reusable HUD password is configured. Sign-in is off by default.")
                return 0
            if args.password_command == "clear":
                clear_hud_password()
                print("Reusable HUD password cleared. Sign-in remains off by default; --require-sign-in will use a random password.")
                return 0
            if not sys.stdin.isatty() or not sys.stderr.isatty():
                raise InstallError("choose a HUD password in an interactive terminal; do not pass it as an argument")
            try:
                with warnings.catch_warnings():
                    warnings.simplefilter("error", getpass.GetPassWarning)
                    first = getpass.getpass("New HUD password (8-64 printable ASCII characters): ")
                    confirm = getpass.getpass("Repeat new HUD password: ")
            except getpass.GetPassWarning as exc:
                raise InstallError("this terminal cannot hide HUD password entry") from exc
            except (EOFError, KeyboardInterrupt) as exc:
                raise InstallError("HUD password change was cancelled") from exc
            try:
                first_bytes = _password_bytes(first)
                confirm_bytes = _password_bytes(confirm)
            except ValueError as exc:
                raise InstallError(str(exc)) from exc
            if not hmac.compare_digest(first_bytes, confirm_bytes):
                raise InstallError("HUD passwords did not match")
            set_hud_password(first)
            print("HUD password changed for --require-sign-in launches. The password was not printed or stored in plaintext.")
            return 0
        result = uninstall()
        if result["status"] == "not_installed":
            print("MEGALODON was not installed for this user. Data and settings were unchanged.")
        else:
            print("MEGALODON code and launchers were removed. Local data and settings were preserved.")
        return 0
    except InstallError as exc:
        print(f"megalodon installer: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
