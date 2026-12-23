"""User installation owns bounded artifacts and preserves local data."""

from __future__ import annotations

import errno
import json
from pathlib import Path
import os
import shutil
import stat
import subprocess
from types import SimpleNamespace
import warnings

import pytest

from megalodon import __version__, hud_autostart, install_lifecycle, local_install

pytestmark = pytest.mark.usefixtures('installer_fixture_ancestry')


def test_chosen_hud_password_is_private_rotatable_and_resettable(layout):
    first = "synthetic private phrase 123"
    second = "different private phrase 456"
    assert local_install.load_hud_password_verifier(layout) is None
    local_install.set_hud_password(first, layout)
    raw = layout.hud_password.read_bytes()
    assert first.encode() not in raw
    assert stat.S_IMODE(layout.hud_password.stat().st_mode) == 0o600
    verifier = local_install.load_hud_password_verifier(layout)
    assert verifier is not None and verifier.verify(first.encode())
    assert not verifier.verify(b"incorrect password 123")
    local_install.set_hud_password(second, layout)
    updated = local_install.load_hud_password_verifier(layout)
    assert updated is not None and updated.verify(second.encode())
    assert not updated.verify(first.encode())
    local_install.clear_hud_password(layout)
    assert local_install.load_hud_password_verifier(layout) is None


def test_shorter_chosen_password_is_accepted_but_too_short_is_refused(layout):
    local_install.set_hud_password("eight88!", layout)
    verifier = local_install.load_hud_password_verifier(layout)
    assert verifier is not None and verifier.verify(b"eight88!")
    with pytest.raises(ValueError, match="8 to 64"):
        local_install.set_hud_password("short7!", layout)
    assert local_install.load_hud_password_verifier(layout) == verifier


def test_unsafe_hud_password_record_never_falls_back_to_random(layout):
    local_install.set_hud_password("synthetic private phrase 123", layout)
    layout.hud_password.chmod(0o644)
    with pytest.raises(local_install.InstallError, match="owner-only"):
        local_install.load_hud_password_verifier(layout)
    with pytest.raises(local_install.InstallError, match="owner-only"):
        local_install.set_hud_password("another private phrase 123", layout)
    layout.hud_password.chmod(0o600)
    layout.hud_password.write_text('{"schema":"unknown"}')
    with pytest.raises(local_install.InstallError, match="invalid"):
        local_install.load_hud_password_verifier(layout)


def test_password_command_requires_private_terminal_and_never_echoes_secret(layout, monkeypatch, capsys):
    monkeypatch.setattr(local_install, "install_paths", lambda: layout)
    monkeypatch.setattr(local_install, "sys", SimpleNamespace(
        stdin=SimpleNamespace(isatty=lambda: False),
        stderr=SimpleNamespace(isatty=lambda: True, write=lambda _: None),
    ))
    assert local_install.main(["password", "set"]) == 2
    assert not layout.hud_password.exists()
    prompts = iter(["synthetic private phrase 123"] * 2)
    monkeypatch.setattr(local_install, "sys", SimpleNamespace(
        stdin=SimpleNamespace(isatty=lambda: True),
        stderr=SimpleNamespace(isatty=lambda: True, write=lambda _: None),
    ))
    monkeypatch.setattr(local_install.getpass, "getpass", lambda _: next(prompts))
    assert local_install.main(["password", "set"]) == 0
    output = capsys.readouterr().out
    assert "synthetic private phrase 123" not in output
    assert local_install.load_hud_password_verifier(layout) is not None


def test_password_command_refuses_getpass_echo_fallback(layout, monkeypatch, capsys):
    monkeypatch.setattr(local_install, "install_paths", lambda: layout)
    errors = []
    monkeypatch.setattr(local_install, "sys", SimpleNamespace(
        stdin=SimpleNamespace(isatty=lambda: True),
        stderr=SimpleNamespace(isatty=lambda: True, write=errors.append),
    ))

    def warning_fallback(_prompt):
        warnings.warn("password may be echoed", local_install.getpass.GetPassWarning, stacklevel=2)
        return "synthetic private phrase 123"

    monkeypatch.setattr(local_install.getpass, "getpass", warning_fallback)
    assert local_install.main(["password", "set"]) == 2
    assert not layout.hud_password.exists()
    output = capsys.readouterr()
    assert "cannot hide HUD password entry" in "".join(errors)
    assert "synthetic private phrase 123" not in output.out + output.err + "".join(errors)


@pytest.fixture
def layout(tmp_path, monkeypatch):
    home = tmp_path / "home with % sign"
    home.mkdir()
    home.chmod(0o700)
    paths = local_install.install_paths({
        "HOME": str(home),
        "XDG_DATA_HOME": str(home / "share"),
        "XDG_CONFIG_HOME": str(home / "config"),
    })
    monkeypatch.setattr(local_install, "_require_supported_user", lambda: None)
    # Never ask the real user service manager; individual tests fake its answer.
    monkeypatch.setattr(hud_autostart, "_service_state", lambda: None, raising=False)
    return paths


@pytest.fixture
def source(tmp_path):
    checkout = tmp_path / "reviewed checkout"
    package = checkout / "megalodon"
    package.mkdir(parents=True)
    (package / "__init__.py").write_text(f'__version__ = "{__version__}"\n')
    (checkout / "pyproject.toml").write_text(
        '[build-system]\nrequires=["setuptools>=77"]\nbuild-backend="setuptools.build_meta"\n'
        '[project]\nname="megalodon-defense"\nversion="0.0.0"\n'
    )
    return checkout


def release_factory(paths, ids):
    def create(_paths, _source):
        release_id = next(ids)
        release = paths.releases / release_id
        python = release / "venv" / "bin" / "python"
        python.parent.mkdir(parents=True)
        python.write_text("synthetic interpreter")
        python.chmod(0o755)
        return release_id, {
            "id": release_id,
            "version": __version__,
            "installed_at": "2026-09-20T12:00:00Z",
        }
    return create


def test_forty_retained_releases_round_trip_and_next_update_is_refused(layout, source, monkeypatch):
    identifiers = [f"1.0-20261024T1700{i:02d}Z-a{i:07x}" for i in range(41)]
    monkeypatch.setattr(local_install, "_create_release", release_factory(layout, iter(identifiers)))
    monkeypatch.setattr(install_lifecycle, "retire_releases", lambda paths, manifest: manifest)
    for _ in range(40):
        local_install.install(source, layout)
    assert len(local_install._load_manifest(layout)['releases']) == 40
    before = layout.manifest.read_bytes()
    with pytest.raises(local_install.InstallError, match="Retained-release limit"):
        local_install.install(source, layout)
    assert layout.manifest.read_bytes() == before
    assert len(list(layout.releases.iterdir())) == 40
    invalid = json.loads(before)
    invalid['releases'].append(dict(id=identifiers[-1], version=__version__, installed_at='2026-10-24T17:00:00Z'))
    layout.manifest.write_text(json.dumps(invalid))
    with pytest.raises(local_install.InstallError, match="invalid release list"):
        local_install._load_manifest(layout)


def test_a_manifest_holding_a_number_longer_than_python_reads_is_invalid(layout):
    layout.manifest.parent.mkdir(parents=True, exist_ok=True)
    layout.manifest.write_text('{"schema": ' + "1" * 5000 + "}")
    with pytest.raises(local_install.InstallError, match="installation manifest is invalid"):
        local_install._load_manifest(layout)


def test_paths_require_absolute_xdg_values(tmp_path):
    with pytest.raises(local_install.InstallError, match="XDG_DATA_HOME"):
        local_install.install_paths({"HOME": str(tmp_path), "XDG_DATA_HOME": "relative"})


def test_shell_entry_ignores_python_environment_overrides():
    source = (Path(__file__).parents[1] / "scripts" / "install-local.sh").read_text()
    assert '"$1" -I -c' in source
    assert 'exec "$local_python" -E -s -m megalodon.local_install install' in source
    assert 'exec "$local_python" -E -s -m megalodon.local_install "$@"' in source


def test_manager_help_matches_desktop_update_guide():
    parser = local_install.build_parser()
    help_text = parser.format_help()
    guide = (Path(__file__).parents[1] / "docs/updating.md").read_text()
    assert parser.prog == "megalodon-manage"
    for args in (["status"], ["maintenance", "update"]):
        example = '"$HOME/.local/bin/megalodon-manage" ' + " ".join(args)
        assert example in help_text and example in guide
        parsed = parser.parse_args(args)
        assert parsed.command == args[0]
        if parsed.command == "maintenance":
            assert parsed.action == "update"


def test_checkout_wrappers_distinguish_installed_maintenance_from_source_update():
    if not shutil.which('bash'):
        pytest.skip('Bash required')
    root = Path(__file__).parents[1]
    environment = dict(os.environ, MEGALODON_PYTHON='/synthetic/not-a-python')
    help_result = subprocess.run(['bash', str(root / 'scripts/install-local.sh'), '--help'],
                                 env=environment, capture_output=True, text=True, timeout=5)
    assert help_result.returncode == 0
    assert 'installed manager' in help_result.stdout and 'does not fetch a GitHub update' in help_result.stdout
    assert '"$HOME/.local/bin/megalodon-manage" maintenance update' in help_result.stdout
    assert '"$HOME/.local/bin/megalodon-manage" maintenance uninstall' in help_result.stdout
    wrong_entry = subprocess.run(['bash', str(root / 'scripts/install-local.sh'), 'maintenance', 'update'],
                                 env=environment, capture_output=True, text=True, timeout=5)
    assert wrong_entry.returncode == 2 and wrong_entry.stdout == ''
    assert 'megalodon-manage' in wrong_entry.stderr and 'docs/updating.md' in wrong_entry.stderr
    launcher = subprocess.run(['bash', str(root / 'Start-MEGALODON.sh'), '--help'],
                              env=environment, capture_output=True, text=True, timeout=5)
    assert launcher.returncode == 0 and 'does not fetch GitHub' in launcher.stdout
    assert '"$HOME/.local/bin/megalodon-manage" maintenance update' in launcher.stdout


@pytest.mark.parametrize('override', ['/synthetic/not-a-python', 'python3'])
@pytest.mark.parametrize('script,action', [('scripts/install-local.sh', 'status'), ('Start-MEGALODON.sh', '--check')])
def test_checkout_wrappers_refuse_explicit_invalid_python_without_fallback(override, script, action):
    if not shutil.which('bash') or not hasattr(os, 'geteuid') or os.geteuid() == 0:
        pytest.skip('ordinary Linux shell required')
    root = Path(__file__).parents[1]
    result = subprocess.run(['bash', str(root / script), action],
                            env=dict(os.environ, MEGALODON_PYTHON=override),
                            capture_output=True, text=True, timeout=5)
    assert result.returncode == 2 and result.stdout == ''
    assert 'MEGALODON_PYTHON must be an absolute path' in result.stderr


def test_installation_directories_reject_symlinked_ancestors_and_writable_public_leaf(tmp_path):
    target = tmp_path / "target"
    target.mkdir()
    linked = tmp_path / "linked"
    linked.symlink_to(target, target_is_directory=True)
    with pytest.raises(local_install.InstallError, match="ancestry is unsafe"):
        local_install._owned_directory(linked / "app", private=True)

    public = tmp_path / "public"
    public.mkdir()
    public.chmod(0o777)
    with pytest.raises(local_install.InstallError, match="group- or world-writable"):
        local_install._owned_directory(public, private=False)

    unsafe_parent = tmp_path / "unsafe-parent"
    unsafe_parent.mkdir()
    unsafe_parent.chmod(0o777)
    safe_leaf = unsafe_parent / "bin"
    safe_leaf.mkdir()
    safe_leaf.chmod(0o755)
    with pytest.raises(local_install.InstallError, match="ancestry is group- or world-writable"):
        local_install._owned_directory(safe_leaf, private=False)


def test_installation_refuses_foreign_owner_inside_fixture(tmp_path, monkeypatch):
    foreign = tmp_path / 'foreign-owner'
    foreign.mkdir(mode=0o700)
    real_lstat = Path.lstat
    other_uid = 12345 if os.geteuid() != 12345 else 12346

    def observed(path, *args, **kwargs):
        info = real_lstat(path, *args, **kwargs)
        if path == foreign:
            return SimpleNamespace(st_mode=info.st_mode, st_uid=other_uid)
        return info

    monkeypatch.setattr(Path, 'lstat', observed)
    # A real foreign external ancestor must still refuse in native mode. In
    # synthetic fixture mode (or on a normal host), the inner owner is reached.
    expected = next((parent for parent in reversed(foreign.parents)
                     if parent != parent.parent and parent.lstat().st_uid not in {0, os.geteuid()}), foreign)
    with pytest.raises(local_install.InstallError, match='untrusted owner') as refusal:
        local_install._owned_directory(foreign / 'app', private=True)
    assert str(refusal.value) == f'installation directory ancestry has an untrusted owner: {expected}'
    assert not (foreign / 'app').exists()


def test_fixture_ancestry_preserves_real_modes_and_fixture_owner(tmp_path, request):
    actual = os.lstat(tmp_path)
    observed = tmp_path.lstat()
    assert (actual.st_uid, actual.st_mode) == (observed.st_uid, observed.st_mode)
    simulate = request.config.getoption('--synthetic-installer-ancestry')
    for parent in tmp_path.parents:
        actual = os.lstat(parent)
        observed = parent.lstat()
        assert (actual.st_mode, actual.st_dev, actual.st_ino) == (observed.st_mode, observed.st_dev, observed.st_ino)
        expected_uid = (0 if simulate and parent != parent.parent and stat.S_ISDIR(actual.st_mode)
                        and actual.st_uid not in {0, os.geteuid()} else actual.st_uid)
        assert observed.st_uid == expected_uid


def test_desktop_exec_quotes_spaces_dollars_and_field_codes():
    encoded = local_install._desktop_exec(Path('/home/a b/$tools/100%/app"name\\dir'))
    assert encoded == r'"/home/a b/\\$tools/100%%/app\\"name\\\\dir"'


def test_subprocess_environment_blocks_destination_and_python_import_overrides():
    clean = local_install._subprocess_environment({
        "PATH": "/usr/bin",
        "PIP_TARGET": "/tmp/escape-target",
        "PIP_PREFIX": "/tmp/escape-prefix",
        "PIP_USER": "1",
        "PIP_CONFIG_FILE": "/tmp/escape-config",
        "PIP_INDEX_URL": "https://packages.example/simple",
        "PYTHONPATH": "/tmp/import-escape",
        "PYTHONUSERBASE": "/tmp/userbase-escape",
    })
    assert clean["PATH"] == "/usr/bin"
    assert clean["PIP_INDEX_URL"] == "https://packages.example/simple"
    assert clean["PIP_CONFIG_FILE"] == os.devnull
    assert clean["PIP_DISABLE_PIP_VERSION_CHECK"] == "1"
    assert clean["PIP_NO_CACHE_DIR"] == "1"
    assert clean["PYTHONNOUSERSITE"] == "1"
    for key in ("PIP_TARGET", "PIP_PREFIX", "PIP_USER", "PYTHONPATH", "PYTHONUSERBASE"):
        assert key not in clean


def test_install_repair_status_and_uninstall_preserve_data_and_settings(
    layout, source, monkeypatch, capsys
):
    monkeypatch.setattr(
        local_install,
        "_create_release",
        release_factory(layout, iter(["1.0-20260920T120000Z-a1b2c3d4"])),
    )
    manifest = local_install.install(source, layout)
    assert manifest["schema"] == local_install.MANIFEST_SCHEMA
    assert layout.current.is_symlink()
    assert Path(layout.current.readlink()) == layout.releases / manifest["active_release"]
    assert layout.hud_launcher.stat().st_mode & 0o111
    assert " -I -m megalodon hud " in layout.hud_launcher.read_text()
    assert "--open-browser" in layout.hud_launcher.read_text()
    assert "MEGALODON_INSTALL_MODE=desktop" in layout.hud_launcher.read_text()
    assert " -I -m megalodon.local_install " in layout.manager_launcher.read_text()
    assert "Terminal=true" in layout.desktop_entry.read_text()
    assert "Exec=" + local_install._desktop_exec(layout.hud_launcher) in layout.desktop_entry.read_text()
    assert layout.icon.read_text().startswith("<svg")

    marker = layout.data / "keep.db"
    marker.write_bytes(b"operator data")
    settings_before = layout.settings.read_bytes()
    local_install.set_hud_password("synthetic private phrase 123", layout)
    password_before = layout.hud_password.read_bytes()
    code, receipt = local_install.status(layout)
    assert code == 0
    assert receipt["status"] == "ready"
    assert receipt["selected_release"] == manifest["active_release"]
    assert set(receipt["artifacts"].values()) == {"ready"}
    monkeypatch.setattr(local_install, "install_paths", lambda: layout)
    assert local_install.main(["status"]) == 0
    assert f"Selected release: {manifest['active_release']}" in capsys.readouterr().out
    assert local_install.main(["status", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["selected_release"] == manifest["active_release"]

    layout.desktop_entry.unlink()
    repaired = local_install.repair(layout)
    assert repaired["status"] == "ready"
    assert marker.read_bytes() == b"operator data"
    assert layout.settings.read_bytes() == settings_before
    assert layout.hud_password.read_bytes() == password_before

    removed = local_install.uninstall(layout)
    assert removed == {
        "schema": "megalodon-local-uninstall-v1",
        "status": "removed",
        "data": "preserved",
    }
    assert not layout.hud_launcher.exists()
    assert not layout.manager_launcher.exists()
    assert not layout.desktop_entry.exists()
    assert marker.read_bytes() == b"operator data"
    assert layout.settings.read_bytes() == settings_before
    assert layout.hud_password.read_bytes() == password_before


# Ctrl-C during the manifest fsync must roll back like an I/O error;
# otherwise selector and manifest disagree and repair refuses.
@pytest.mark.parametrize("failure", [OSError("synthetic manifest failure"), KeyboardInterrupt()],
                         ids=["os-error", "interrupt"])
def test_upgrade_rolls_back_selection_and_artifacts_if_manifest_write_fails(
    layout, source, monkeypatch, failure
):
    ids = iter([
        "1.0-20260920T120000Z-a1b2c3d4",
        "1.0-20260920T120100Z-e5f6a7b8",
    ])
    monkeypatch.setattr(local_install, "_create_release", release_factory(layout, ids))
    first = local_install.install(source, layout)
    first_manifest = layout.manifest.read_bytes()
    first_launcher = layout.hud_launcher.read_bytes()
    real_write = local_install._atomic_write

    def fail_manifest(path, value, mode):
        if path == layout.manifest:
            raise failure
        return real_write(path, value, mode)

    monkeypatch.setattr(local_install, "_atomic_write", fail_manifest)
    with pytest.raises(type(failure)):
        local_install.install(source, layout)
    assert layout.manifest.read_bytes() == first_manifest
    assert layout.hud_launcher.read_bytes() == first_launcher
    assert Path(layout.current.readlink()) == layout.releases / first["active_release"]
    assert not (layout.releases / "1.0-20260920T120100Z-e5f6a7b8").exists()


@pytest.mark.parametrize("destination", ["desktop_entry", "current", "manifest"])
def test_upgrade_retries_after_transient_storage_exhaustion(layout, source, monkeypatch, destination):
    """Fail one atomic replacement, leaving space available for rollback and retry."""
    from megalodon.storage import Store

    original, failed, retry = (
        "1.0-20260920T120000Z-a1b2c3d4",
        "1.0-20260920T120100Z-e5f6a7b8",
        "1.0-20260920T120200Z-cafefeed",
    )
    monkeypatch.setattr(local_install, "_create_release",
                        release_factory(layout, iter((original, failed, retry))))
    local_install.install(source, layout)
    database = layout.data / "megalodon.db"
    with Store(database, create=False) as writer:
        writer.finish_ingestion_run(writer.start_ingestion_run("sample"), "source_exhausted")
    settings = layout.settings.read_bytes() + b"\n# operator preference\n"
    layout.settings.write_bytes(settings)
    history = database.read_bytes()
    manifest = layout.manifest.read_bytes()
    launcher = layout.hud_launcher.read_bytes()

    # A changed launcher makes a partial update visible even before activation.
    artifacts = local_install._artifact_contents(layout)
    artifacts["hud_launcher"] += b"# synthetic update\n"
    monkeypatch.setattr(local_install, "_artifact_contents", lambda paths: artifacts)
    target = getattr(layout, destination)
    replace = os.replace
    interrupted = []

    def exhaust_once(src, dst, **kwargs):
        if dst == target and not interrupted:
            assert layout.hud_launcher.read_bytes() == artifacts["hud_launcher"]
            selected = failed if destination == "manifest" else original
            assert layout.current.readlink() == layout.releases / selected
            interrupted.append(Path(src))
            raise OSError(errno.ENOSPC, "synthetic storage exhaustion")
        return replace(src, dst, **kwargs)

    with monkeypatch.context() as fault:
        fault.setattr(os, "replace", exhaust_once)
        with pytest.raises(OSError) as error:
            local_install.install(source, layout)
    assert error.value.errno == errno.ENOSPC
    assert len(interrupted) == 1 and not os.path.lexists(interrupted[0])
    assert layout.current.readlink() == layout.releases / original
    assert layout.manifest.read_bytes() == manifest
    assert layout.hud_launcher.read_bytes() == launcher
    assert not (layout.releases / failed).exists()
    assert local_install.status(layout)[0] == 0
    assert (layout.settings.read_bytes(), database.read_bytes()) == (settings, history)

    updated = local_install.install(source, layout)
    assert (updated["active_release"], updated["previous_release"]) == (retry, original)
    assert layout.current.readlink() == layout.releases / retry
    assert layout.hud_launcher.read_bytes() == artifacts["hud_launcher"]
    assert local_install.status(layout)[0] == 0
    assert (layout.settings.read_bytes(), database.read_bytes()) == (settings, history)


def test_failed_restart_during_rollback_still_removes_the_new_release(layout, source, monkeypatch):
    ids = iter(["1.0-20260920T120000Z-a1b2c3d4", "1.0-20260920T120100Z-e5f6a7b8"])
    factory = release_factory(layout, ids)

    def create(paths, checkout):
        identifier, value = factory(paths, checkout)
        (paths.releases / identifier / "release.json").write_text(json.dumps({"package_sha256": "a" * 64}))
        return identifier, value

    monkeypatch.setattr(local_install, "_create_release", create)
    monkeypatch.setattr(install_lifecycle, "retire_releases", lambda paths, manifest: manifest)
    first = local_install.install(source, layout)
    monkeypatch.setattr(install_lifecycle, "service_running", lambda paths: True)
    calls = []

    def action(name):
        calls.append(name)
        if calls == ["stop", "start", "stop", "start"]:
            raise local_install.InstallError("synthetic restart failure")

    monkeypatch.setattr(install_lifecycle, "service_action", action)

    def verify(paths, digest):
        raise local_install.InstallError("synthetic readiness failure")

    monkeypatch.setattr(install_lifecycle, "verify_running", verify)
    with pytest.raises(local_install.InstallError, match="restart"):
        local_install.install(source, layout)
    assert Path(layout.current.readlink()) == layout.releases / first["active_release"]
    # No release outside the manifest is left for uninstall to miss.
    assert sorted(p.name for p in layout.releases.iterdir()) == [first["active_release"]]


def test_upgrade_replaces_legacy_reopen_launcher_without_changing_service_or_data(layout, source, monkeypatch):
    from megalodon import hud_autostart

    ids = iter(["1.0-20260920T120000Z-a1b2c3d4", "1.0-20260920T120100Z-e5f6a7b8"])
    monkeypatch.setattr(local_install, "_create_release", release_factory(layout, ids))
    current_contents = local_install._artifact_contents

    def legacy_contents(paths):
        values = current_contents(paths)
        values["hud_launcher"] = values["hud_launcher"].replace(b'if [ "$#" -eq 0 ] && ', b'if ')
        return values

    monkeypatch.setattr(local_install, "_artifact_contents", legacy_contents)
    first = local_install.install(source, layout)
    marker = layout.data / "saved-evidence"
    marker.write_bytes(b"synthetic saved evidence")
    settings_before = layout.settings.read_bytes()
    unit = hud_autostart.unit_path(layout)
    unit.parent.mkdir(parents=True)
    unit.write_bytes(hud_autostart.unit_contents(layout))
    unit_before = unit.read_bytes()
    monkeypatch.setattr(hud_autostart, "_systemctl", lambda *args: pytest.fail("Upgrade changed host services"))
    monkeypatch.setattr(local_install, "_artifact_contents", current_contents)
    second = local_install.install(source, layout)
    assert second["previous_release"] == first["active_release"]
    assert layout.hud_launcher.read_bytes() == current_contents(layout)["hud_launcher"]
    assert local_install.status(layout)[0] == 0
    assert layout.settings.read_bytes() == settings_before
    assert marker.read_bytes() == b"synthetic saved evidence"
    assert unit.read_bytes() == unit_before


def test_modified_managed_file_blocks_repair_and_uninstall(layout, source, monkeypatch):
    monkeypatch.setattr(
        local_install,
        "_create_release",
        release_factory(layout, iter(["1.0-20260920T120000Z-a1b2c3d4"])),
    )
    local_install.install(source, layout)
    layout.hud_launcher.write_text("user replacement")
    with pytest.raises(local_install.InstallError, match="modified"):
        local_install.repair(layout)
    with pytest.raises(local_install.InstallError, match="modified"):
        local_install.uninstall(layout)
    assert layout.manifest.exists()
    assert layout.current.is_symlink()


@pytest.mark.parametrize('damage', ['launcher', 'selector', 'release_symlink', 'release_file'])
def test_failed_uninstall_preflight_never_stops_hud(layout, source, monkeypatch, damage):
    from megalodon import hud_autostart

    ids = iter(['synthetic-first', 'synthetic-second'])
    monkeypatch.setattr(local_install, '_create_release', release_factory(layout, ids))
    first = local_install.install(source, layout)
    local_install.install(source, layout)
    unit = hud_autostart.unit_path(layout)
    local_install._create_directory_chain(unit.parent, 0o700)
    unit.write_bytes(hud_autostart.unit_contents(layout))
    unit_before = unit.read_bytes()
    manifest_before = layout.manifest.read_bytes()
    previous = layout.releases / first['active_release']
    if damage == 'launcher':
        layout.hud_launcher.write_text('operator replacement')
    elif damage == 'selector':
        layout.current.unlink()
        layout.current.symlink_to(previous)
    else:
        shutil.rmtree(previous)
        if damage == 'release_symlink':
            previous.symlink_to(layout.data)
        else:
            previous.write_text('unrelated file')
    monkeypatch.setattr(hud_autostart, '_systemctl', lambda *args: pytest.fail('Refused uninstall stopped the HUD'))

    with pytest.raises(local_install.InstallError):
        local_install.uninstall(layout)

    assert unit.read_bytes() == unit_before
    assert layout.manifest.read_bytes() == manifest_before
    assert layout.manager_launcher.exists()
    assert layout.settings.exists()


def test_valid_uninstall_stops_managed_service_before_removing_code(layout, source, monkeypatch):
    from megalodon import hud_autostart

    monkeypatch.setattr(local_install, '_create_release', release_factory(layout, iter(['synthetic-release'])))
    local_install.install(source, layout)
    unit = hud_autostart.unit_path(layout)
    local_install._create_directory_chain(unit.parent, 0o700)
    unit.write_bytes(hud_autostart.unit_contents(layout))
    evidence = layout.data / 'keep.db'
    evidence.write_bytes(b'private fixture')
    calls = []
    def systemctl(*args):
        assert layout.hud_launcher.exists() and layout.manifest.exists()
        calls.append(args)
    monkeypatch.setattr(hud_autostart, '_systemctl', systemctl)

    assert local_install.uninstall(layout)['status'] == 'removed'

    assert calls == [('disable', '--now', hud_autostart.UNIT), ('daemon-reload',)]
    assert not unit.exists() and not layout.hud_launcher.exists()
    assert evidence.read_bytes() == b'private fixture'
    assert layout.settings.exists()


def test_changed_launcher_mode_is_not_reported_ready_or_silently_repaired(
    layout, source, monkeypatch
):
    monkeypatch.setattr(
        local_install,
        "_create_release",
        release_factory(layout, iter(["1.0-20260920T120000Z-a1b2c3d4"])),
    )
    local_install.install(source, layout)
    layout.hud_launcher.chmod(0o644)
    code, receipt = local_install.status(layout)
    assert code == 2
    assert receipt["artifacts"]["hud_launcher"] == "modified"
    with pytest.raises(local_install.InstallError, match="modified"):
        local_install.repair(layout)
    with pytest.raises(local_install.InstallError, match="modified"):
        local_install.uninstall(layout)


def test_non_executable_release_interpreter_needs_reinstall(layout, source, monkeypatch):
    monkeypatch.setattr(
        local_install,
        "_create_release",
        release_factory(layout, iter(["1.0-20260920T120000Z-a1b2c3d4"])),
    )
    manifest = local_install.install(source, layout)
    python = layout.releases / manifest["active_release"] / "venv" / "bin" / "python"
    python.chmod(0o644)
    code, receipt = local_install.status(layout)
    assert code == 2
    assert receipt["release"] == "needs_attention"
    assert receipt["selected_release"] == manifest["active_release"]
    with pytest.raises(local_install.InstallError, match="release is incomplete"):
        local_install.repair(layout)


def test_repair_checks_all_generated_hashes_before_restoring_a_missing_file(
    layout, source, monkeypatch
):
    monkeypatch.setattr(
        local_install,
        "_create_release",
        release_factory(layout, iter(["1.0-20260920T120000Z-a1b2c3d4"])),
    )
    local_install.install(source, layout)
    layout.desktop_entry.unlink()
    original = local_install._artifact_contents

    def changed(paths):
        values = original(paths)
        values["desktop_entry"] += b"X-Changed=true\n"
        return values

    monkeypatch.setattr(local_install, "_artifact_contents", changed)
    with pytest.raises(local_install.InstallError, match="cannot safely rewrite"):
        local_install.repair(layout)
    assert not layout.desktop_entry.exists()


def test_untracked_destination_refuses_before_release_creation(layout, source, monkeypatch):
    local_install._owned_directory(layout.hud_launcher.parent, private=False)
    layout.hud_launcher.write_text("unrelated")
    monkeypatch.setattr(
        local_install,
        "_create_release",
        lambda *_: pytest.fail("release must not be created"),
    )
    with pytest.raises(local_install.InstallError, match="untracked file"):
        local_install.install(source, layout)
    assert layout.hud_launcher.read_text() == "unrelated"


@pytest.mark.parametrize("release_id", [".", "..", "../outside", "/absolute", "-leading"])
def test_release_identity_cannot_escape_the_release_directory(layout, release_id):
    with pytest.raises(local_install.InstallError, match="release identity"):
        local_install._expected_release(layout, release_id)


def test_status_without_manifest_is_read_only(layout):
    code, receipt = local_install.status(layout)
    assert code == 1
    assert receipt["status"] == "not_installed"
    assert not layout.app.exists()
    assert not layout.config.exists()


def test_uninstall_completes_when_a_manifest_release_is_already_missing(
    layout, source, monkeypatch
):
    ids = iter([
        "1.0-20260920T120000Z-a1b2c3d4",
        "1.0-20260920T120100Z-e5f6a7b8",
    ])
    monkeypatch.setattr(local_install, "_create_release", release_factory(layout, ids))
    first = local_install.install(source, layout)
    second = local_install.install(source, layout)
    shutil.rmtree(layout.releases / first["active_release"])
    shutil.rmtree(layout.releases / second["active_release"])
    marker = layout.data / "keep.db"
    marker.write_bytes(b"operator data")

    assert local_install.uninstall(layout)["status"] == "removed"
    assert marker.read_bytes() == b"operator data"
    assert not layout.manifest.exists()


def test_interrupted_uninstall_can_be_finished_and_reinstalled(layout, source, monkeypatch):
    from megalodon import hud_autostart

    monkeypatch.setattr(hud_autostart, "_systemctl", lambda *args: None)
    ids = iter([
        "1.0-20260920T120000Z-a1b2c3d4",
        "1.0-20260920T120100Z-e5f6a7b8",
        "1.0-20260920T120200Z-c9d0e1f2",
    ])
    monkeypatch.setattr(local_install, "_create_release", release_factory(layout, ids))
    local_install.install(source, layout)
    local_install.install(source, layout)
    marker = layout.data / "keep.db"
    marker.write_bytes(b"operator data")
    remove = shutil.rmtree
    calls = []

    def interrupted(path, *args, **kwargs):
        calls.append(path)
        if len(calls) == 2:
            # Part of the active release is gone when the removal stops.
            (Path(path) / "venv" / "bin" / "python").unlink()
            raise OSError(5, "test-only interruption")
        return remove(path, *args, **kwargs)

    monkeypatch.setattr(local_install.shutil, "rmtree", interrupted)
    with pytest.raises(local_install.InstallError, match="run it again"):
        local_install.uninstall(layout)
    assert layout.manifest.exists() and not os.path.lexists(layout.current)
    monkeypatch.setattr(local_install.shutil, "rmtree", remove)

    assert local_install.uninstall(layout)["status"] == "removed"
    assert not layout.manifest.exists() and marker.read_bytes() == b"operator data"
    assert local_install.install(source, layout)["active_release"] == "1.0-20260920T120200Z-c9d0e1f2"


def test_missing_ensurepip_refuses_before_install_writes(layout, source, monkeypatch):
    def missing(command, *, capture):
        assert command[:3] == [local_install.sys.executable, "-IB", "-c"]
        assert "ensurepip" in command[3] and capture
        return subprocess.CompletedProcess(command, 1, "", "private traceback")

    monkeypatch.setattr(local_install, "_run", missing)
    with pytest.raises(local_install.InstallError, match="ensurepip") as error:
        local_install.install(source, layout)
    assert "python3-venv" in str(error.value) and "private traceback" not in str(error.value)
    assert not layout.app.exists() and not layout.config.exists()
    assert not layout.hud_launcher.exists()


def test_interrupted_release_build_leaves_no_untracked_release(layout, source, monkeypatch):
    local_install._prepare_directories(layout)

    def run(command, *, capture=False):
        if command[1:3] == ["-IB", "-c"]:
            return subprocess.CompletedProcess(command, 0, "", "")
        if command[1:4] == ["-I", "-m", "venv"]:
            python = Path(command[-1]) / "bin" / "python"
            python.parent.mkdir(parents=True)
            python.write_text("synthetic")
            return subprocess.CompletedProcess(command, 0, "", "")
        raise KeyboardInterrupt  # Ctrl-C during the long package build

    monkeypatch.setattr(local_install, "_run", run)
    with pytest.raises(KeyboardInterrupt):
        local_install.install(source, layout)
    assert list(layout.releases.iterdir()) == [] and not layout.manifest.exists()


def test_mutating_actions_refuse_an_overlapping_maintenance_lock(layout):
    local_install._prepare_directories(layout)
    with local_install._mutation_lock(layout):
        with pytest.raises(local_install.InstallError, match="already running"):
            local_install.repair(layout)


def test_root_install_is_refused(monkeypatch, source):
    monkeypatch.setattr(local_install.os, "geteuid", lambda: 0)
    with pytest.raises(local_install.InstallError, match="not root"):
        local_install.install(source)


def test_release_creation_uses_private_venv_and_installed_import(layout, source, monkeypatch):
    local_install._prepare_directories(layout)
    (source / "MANIFEST.in").write_text("recursive-include docs *")
    (source / "LICENSES").mkdir()
    (source / "LICENSES/CC0-1.0.txt").write_bytes(b"fixture license")
    stale=source/'build/lib/megalodon/deleted_module.py'
    stale.parent.mkdir(parents=True);stale.write_text('obsolete build artifact')
    calls = []

    def run(command, *, capture=False):
        calls.append(command)
        if command[1:4] == ["-I", "-m", "venv"]:
            python = Path(command[-1]) / "bin" / "python"
            python.parent.mkdir(parents=True)
            python.write_text("synthetic")
            return subprocess.CompletedProcess(command, 0, "", "")
        if capture:
            from megalodon.build_identity import package_digest
            return subprocess.CompletedProcess(
                command, 0, __import__('json').dumps(dict(version=__version__, inside=True,
                    package_sha256=package_digest(source/'megalodon'))), ""
            )
        clean=Path(command[-1].removesuffix('[geo,knowledge]'))
        assert not (clean / "MANIFEST.in").exists()
        assert (clean / "LICENSES/CC0-1.0.txt").read_bytes() == b"fixture license"
        assert clean!=source and not (clean/'build').exists()
        assert (clean/'megalodon/__init__.py').read_bytes()==(source/'megalodon/__init__.py').read_bytes()
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setattr(local_install, "_run", run)
    monkeypatch.setattr(
        local_install,
        "_release_id",
        lambda: "1.0-20260920T120000Z-a1b2c3d4",
    )
    release_id, receipt = local_install._create_release(layout, source)
    assert release_id == receipt["id"]
    assert calls[0][1:4] == ["-I", "-m", "venv"]
    assert calls[1][1:4] == ["-I", "-m", "pip"]
    clean=Path(calls[1][-1].removesuffix('[geo,knowledge]'))
    assert clean.parent==layout.releases/release_id and not clean.exists()
    assert calls[2][1:3] == ["-I", "-c"]
    assert (layout.releases / release_id / "venv" / "bin" / "python").exists()


def test_uninstall_refuses_while_systemd_runs_unit_from_another_config_home(layout, source, monkeypatch):
    monkeypatch.setattr(local_install, '_create_release', release_factory(layout, iter(['synthetic-release'])))
    local_install.install(source, layout)
    unit = hud_autostart.unit_path(layout)
    local_install._create_directory_chain(unit.parent, 0o700)
    unit.write_bytes(hud_autostart.unit_contents(layout))
    home = layout.hud_launcher.parent.parent.parent
    other = local_install.install_paths({'HOME': str(home), 'XDG_DATA_HOME': str(home / 'share'),
                                         'XDG_CONFIG_HOME': str(home / 'other-config')})
    assert hud_autostart.unit_path(other) != unit and other.manifest == layout.manifest
    monkeypatch.setattr(hud_autostart, '_service_state', lambda: {
        'FragmentPath': str(unit), 'DropInPaths': '', 'LoadState': 'loaded', 'ActiveState': 'active'}, raising=False)
    monkeypatch.setattr(hud_autostart, '_systemctl', lambda *args: pytest.fail('must not change services'))

    with pytest.raises(local_install.InstallError, match='another unit file'):
        local_install.uninstall(other)

    assert unit.exists() and layout.manifest.exists()
    assert (layout.current / 'venv/bin/python').exists()


def test_deeply_nested_manifest_is_refused_not_crashing(layout):
    local_install._prepare_directories(layout)
    layout.manifest.write_text('[' * 60000)
    layout.manifest.chmod(0o600)
    with pytest.raises(local_install.InstallError, match='invalid'):
        local_install.status(layout)


def test_new_install_provisions_empty_audit_and_upgrade_preserves_history(layout, source, monkeypatch):
    from megalodon.storage import DashboardStore, Store
    ids = iter(["1.0-20260920T120000Z-a1b2c3d4", "1.0-20260920T120100Z-e5f6a7b8"])
    monkeypatch.setattr(local_install, "_create_release", release_factory(layout, ids))
    local_install.install(source, layout)
    db = layout.data / "megalodon.db"
    assert stat.S_IMODE(db.stat().st_mode) == 0o600 and db.stat().st_nlink == 1
    with DashboardStore(db) as reader:
        assert not any(reader.summary().values()) and not reader.ingestion_runs()
    with Store(db, create=False) as writer:
        writer.finish_ingestion_run(writer.start_ingestion_run("sample"), "source_exhausted")
    before = db.stat().st_ino, db.read_bytes()
    local_install.install(source, layout)
    assert (db.stat().st_ino, db.read_bytes()) == before
    assert not list(layout.data.glob(".audit-*"))


@pytest.mark.parametrize("suffix", ["", "-wal", "-journal", "-shm"])
def test_install_refuses_invalid_or_orphaned_audit_without_replacement(layout, source, monkeypatch, suffix):
    local_install._prepare_directories(layout)
    db = layout.data / ("megalodon.db" + suffix)
    db.write_bytes(b"preserve")
    db.chmod(0o600)
    monkeypatch.setattr(local_install, "_create_release",
                        release_factory(layout, iter(["1.0-20260920T120000Z-a1b2c3d4"])))
    with pytest.raises(local_install.InstallError, match="audit"):
        local_install.install(source, layout)
    assert db.read_bytes() == b"preserve" and not layout.manifest.exists()
    assert not os.path.lexists(layout.current) and not list(layout.releases.iterdir())
    assert not list(layout.data.glob(".audit-*"))
    if suffix:
        assert not (layout.data / "megalodon.db").exists()


def test_custom_database_stays_outside_installer(layout):
    local_install._prepare_directories(layout)
    other = layout.config / "custom.db"
    layout.settings.write_text(f'[app]\ndb_path = "{other}"\n')
    local_install._initialize_audit(layout)
    assert not other.exists() and not (layout.data / "megalodon.db").exists()


def test_install_keeps_concurrent_audit_creator(layout, monkeypatch):
    local_install._prepare_directories(layout)
    local_install._ensure_settings(layout)
    real_link = os.link
    db = layout.data / "megalodon.db"

    def race(src, dst, **kwargs):
        db.write_bytes(b"another writer")
        return real_link(src, dst, **kwargs)

    monkeypatch.setattr(os, "link", race)
    with pytest.raises(local_install.InstallError, match="audit"):
        local_install._initialize_audit(layout)
    assert db.read_bytes() == b"another writer"


def test_reinstall_preserves_existing_database_and_refuses_link(layout):
    from megalodon.storage import Store
    local_install._prepare_directories(layout)
    local_install._ensure_settings(layout)
    db = layout.data / "megalodon.db"
    with Store(db) as writer:
        writer.finish_ingestion_run(writer.start_ingestion_run("sample"), "source_exhausted")
    before = db.stat().st_ino, db.read_bytes()
    local_install._initialize_audit(layout)
    assert (db.stat().st_ino, db.read_bytes()) == before
    saved = db.rename(layout.data / "saved.db")
    db.symlink_to(saved)
    with pytest.raises(local_install.InstallError, match="audit"):
        local_install._initialize_audit(layout)
    assert (saved.stat().st_ino, saved.read_bytes()) == before


def test_install_adds_a_megalodon_terminal_command_that_follows_the_selected_release(layout, source, monkeypatch):
    ids = iter(["1.0-20260920T120000Z-a1b2c3d4"])
    monkeypatch.setattr(local_install, "_create_release", release_factory(layout, ids))
    manifest = local_install.install(source, layout)
    command = layout.command_launcher
    assert command == layout.hud_launcher.parent / "megalodon"
    assert stat.S_IMODE(command.stat().st_mode) == 0o755
    text = command.read_text()
    assert str(layout.current / "venv" / "bin" / "python") in text
    assert text.rstrip().endswith(' -I -m megalodon "$@"')
    assert "command_launcher" in manifest["artifacts"]
    code, receipt = local_install.status(layout)
    assert code == 0 and receipt["artifacts"]["command_launcher"] == "ready"
    command.unlink()
    assert local_install.status(layout)[0] == 2
    assert local_install.repair(layout)["status"] == "ready"
    assert command.read_text() == text
    local_install.uninstall(layout)
    assert not os.path.lexists(command)


def test_an_existing_megalodon_command_is_left_to_the_user(layout, source, monkeypatch):
    local_install._owned_directory(layout.hud_launcher.parent, private=False)
    layout.command_launcher.write_text("#!/bin/sh\nexec my-own-megalodon \"$@\"\n")
    ids = iter(["1.0-20260920T120000Z-a1b2c3d4", "1.0-20260920T120100Z-e5f6a7b8"])
    monkeypatch.setattr(local_install, "_create_release", release_factory(layout, ids))
    manifest = local_install.install(source, layout)
    assert "command_launcher" not in manifest["artifacts"]
    assert local_install.install(source, layout)["artifacts"].keys() == manifest["artifacts"].keys()
    code, receipt = local_install.status(layout)
    assert code == 0 and "command_launcher" not in receipt["artifacts"]
    local_install.uninstall(layout)
    assert layout.command_launcher.read_text() == "#!/bin/sh\nexec my-own-megalodon \"$@\"\n"


def test_a_manifest_from_before_the_command_loads_repairs_and_upgrades(layout, source, monkeypatch):
    ids = iter(["1.0-20260920T120000Z-a1b2c3d4", "1.0-20260920T120100Z-e5f6a7b8"])
    monkeypatch.setattr(local_install, "_create_release", release_factory(layout, ids))
    local_install.install(source, layout)
    # Recreate what an older installer left: four artifacts and no terminal command.
    legacy = json.loads(layout.manifest.read_text())
    del legacy["artifacts"]["command_launcher"]
    layout.manifest.write_text(json.dumps(legacy))
    layout.command_launcher.unlink()
    assert local_install.status(layout)[0] == 0
    assert local_install.repair(layout)["status"] == "ready"
    assert not os.path.lexists(layout.command_launcher)
    upgraded = local_install.install(source, layout)
    assert "command_launcher" in upgraded["artifacts"]
    assert layout.command_launcher.is_file()
    assert local_install.status(layout)[0] == 0


def test_install_explains_when_the_launcher_folder_is_not_on_path(layout, source, monkeypatch, capsys):
    monkeypatch.setattr(local_install, "_create_release",
                        release_factory(layout, iter(["1.0-20260920T120000Z-a1b2c3d4"])))
    monkeypatch.setattr(local_install, "install_paths", lambda: layout)
    real_install = local_install.install
    monkeypatch.setattr(local_install, "install", lambda source_dir, **kw: real_install(source, layout))
    monkeypatch.setenv("PATH", "/usr/bin:/bin")
    assert local_install.main(["install", "--source", str(source)]) == 0
    out = capsys.readouterr().out
    assert f"{layout.command_launcher.parent} is not on PATH" in out
