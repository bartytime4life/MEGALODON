"""The desktop actions initiate fixed, locally confirmed installer workflows."""

from contextlib import contextmanager
import sys

import pytest

from megalodon import desktop_maintenance as maintenance, local_install, execution_boundary


SHA = "a" * 40


@pytest.fixture
def desktop(tmp_path, monkeypatch):
    paths = local_install.install_paths({"HOME": str(tmp_path)})
    paths.app.mkdir(parents=True, mode=0o700)
    manifest = {"active_release": "release-1", "version": "0.1.0"}
    calls = []

    @contextmanager
    def lock(selected):
        assert selected == paths
        calls.append("lock")
        try:
            yield
        finally:
            calls.append("unlock")

    def stage(directory, commit):
        assert directory.parent == paths.app and directory.is_dir()
        assert commit == SHA
        calls.append("stage")
        return directory

    def installed(source, pyproject, selected):
        assert selected == paths and source.parent == paths.app
        assert pyproject == b"fixture"
        calls.append("install")
        return {"version": "0.1.1"}

    def removed(selected):
        assert selected == paths
        calls.append("uninstall")
        return {"status": "removed", "data": "preserved"}

    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True)
    monkeypatch.setattr(local_install, "_require_supported_user", lambda: None)
    monkeypatch.setattr(local_install, "install_paths", lambda: paths)
    monkeypatch.setattr(local_install, "status", lambda selected: (0, {"version": "0.1.0"}))
    monkeypatch.setattr(local_install, "_load_manifest", lambda selected: dict(manifest))
    monkeypatch.setattr(local_install, "_owned_directory", lambda *args, **kwargs: None)
    monkeypatch.setattr(local_install, "_mutation_lock", lock)
    monkeypatch.setattr(local_install, "_prepare_directories", lambda selected: calls.append("prepare"))
    monkeypatch.setattr(local_install, "_validated_source", lambda source: (source, b"fixture"))
    monkeypatch.setattr(local_install, "_install_selected", installed)
    monkeypatch.setattr(local_install, "_uninstall_selected", removed)
    monkeypatch.setattr(maintenance, "_stage_source", stage)
    return paths, manifest, calls


def _answers(monkeypatch, *values):
    answers = iter(values)
    monkeypatch.setattr("builtins.input", lambda prompt: next(answers))


@pytest.mark.parametrize(("action", "answers"), [
    ("update", ("",)), ("update", (SHA, "no")), ("uninstall", ("yes",)),
])
def test_cancel_has_no_staging_or_mutation(desktop, monkeypatch, action, answers):
    _answers(monkeypatch, *answers)
    assert maintenance.run_interactive(action) == 0
    assert desktop[2] == []


def test_exact_confirmed_update_stages_in_app_directory_then_uses_installer(desktop, monkeypatch):
    _answers(monkeypatch, SHA, "UPDATE MEGALODON")
    assert local_install.main(["maintenance", "update"]) == 0
    assert desktop[2] == ["lock", "stage", "prepare", "install", "unlock"]
    assert list(desktop[0].app.glob("maintenance-source-*")) == []


def test_exact_confirmed_uninstall_uses_existing_managed_removal(desktop, monkeypatch):
    _answers(monkeypatch, "UNINSTALL MEGALODON")
    assert local_install.main(["maintenance", "uninstall"]) == 0
    assert desktop[2] == ["lock", "uninstall", "unlock"]


@pytest.mark.parametrize("bad", ["main", "a" * 39, "A" * 40, "--all", "https://example.com"])
def test_invalid_commit_never_calls_git_or_installer(desktop, monkeypatch, bad):
    _answers(monkeypatch, bad)
    assert maintenance.run_interactive("update") == 2
    assert desktop[2] == []


def test_changed_installed_target_refuses_after_confirmation(desktop, monkeypatch):
    def confirm(prompt):
        desktop[1]["active_release"] = "release-2"
        return "UNINSTALL MEGALODON"

    monkeypatch.setattr("builtins.input", confirm)
    assert maintenance.run_interactive("uninstall") == 2
    assert desktop[2] == ["lock", "unlock"]


def test_status_not_ready_refuses_before_prompt(desktop, monkeypatch):
    monkeypatch.setattr(local_install, "status", lambda selected: (2, {}))
    _answers(monkeypatch)
    assert maintenance.run_interactive("update") == 2
    assert desktop[2] == []


def test_no_terminal_refuses_before_reading_installation(desktop, monkeypatch):
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False)
    _answers(monkeypatch)
    assert maintenance.run_interactive("uninstall") == 2
    assert desktop[2] == []


def test_stage0_denies_before_terminal_or_installation(monkeypatch):
    def denied():
        raise execution_boundary.Stage0Denied()

    monkeypatch.setattr(execution_boundary, "require_effects_allowed", denied)
    monkeypatch.setattr(execution_boundary, "effects_denied", lambda: True)
    _answers(monkeypatch)
    assert maintenance.run_interactive("uninstall", from_menu=True) == 2


def test_menu_actions_name_only_fixed_manager_commands(tmp_path):
    paths = local_install.install_paths({"HOME": str(tmp_path / "home with % sign")})
    entry = local_install._artifact_contents(paths)["desktop_entry"].decode()
    manager = local_install._desktop_exec(paths.manager_launcher)
    assert "Terminal=true\n" in entry and "Actions=Update;Uninstall;\n" in entry
    assert f"[Desktop Action Update]\nName=Update\nExec={manager} maintenance update --from-menu\n" in entry
    assert f"[Desktop Action Uninstall]\nName=Uninstall\nExec={manager} maintenance uninstall --from-menu\n" in entry


@pytest.mark.parametrize("option", ["--yes", "--source", "--url"])
def test_maintenance_has_no_unattended_or_arbitrary_source_option(option):
    with pytest.raises(SystemExit):
        local_install.build_parser().parse_args(["maintenance", "update", option])


def test_git_stage_uses_fixed_repository_commit_and_detached_checkout(tmp_path, monkeypatch):
    commands = []

    def fake_git(directory, args, *, identity=False):
        assert directory == tmp_path
        commands.append(args)
        return SHA if identity else ""

    monkeypatch.setattr(maintenance, "_git", fake_git)
    assert maintenance._stage_source(tmp_path, SHA) == tmp_path
    assert commands == [
        ["init", "--quiet", "--template="],
        ["fetch", "--quiet", "--depth=1", "--no-tags", "--no-recurse-submodules", maintenance.REPOSITORY, SHA],
        ["rev-parse", "--verify", "FETCH_HEAD^{commit}"],
        ["checkout", "--quiet", "--detach", SHA],
        ["rev-parse", "--verify", "HEAD^{commit}"],
    ]


def test_git_mismatched_identity_stops_before_checkout(tmp_path, monkeypatch):
    commands = []

    def fake_git(directory, args, *, identity=False):
        commands.append(args[0])
        return "b" * 40 if identity else ""

    monkeypatch.setattr(maintenance, "_git", fake_git)
    with pytest.raises(local_install.InstallError, match="fetched commit does not match"):
        maintenance._stage_source(tmp_path, SHA)
    assert commands == ["init", "fetch", "rev-parse"]


def test_staged_linked_build_input_refuses(tmp_path, monkeypatch):
    monkeypatch.setattr(maintenance, "_git", lambda directory, args, identity=False: SHA if identity else "")
    (tmp_path / "README.md").symlink_to(tmp_path / "outside-readme")
    with pytest.raises(local_install.InstallError, match="linked build input"):
        maintenance._stage_source(tmp_path, SHA)


def test_failed_staging_is_not_an_install_and_is_cleaned_up(desktop, monkeypatch):
    def fail(directory, commit):
        (directory / "partial").write_text("fixture")
        raise local_install.InstallError("synthetic Git refusal")

    monkeypatch.setattr(maintenance, "_stage_source", fail)
    _answers(monkeypatch, SHA, "UPDATE MEGALODON")
    assert maintenance.run_interactive("update") == 2
    assert desktop[2] == ["lock", "unlock"]
    assert list(desktop[0].app.glob("maintenance-source-*")) == []


def test_git_source_environment_ignores_git_config_and_import_overrides(monkeypatch):
    for key in ("GIT_CONFIG_COUNT", "GIT_DIR", "GIT_SSL_NO_VERIFY", "GIT_CONFIG_GLOBAL",
                "PYTHONPATH", "LD_PRELOAD"):
        monkeypatch.setenv(key, "injected")
    env = maintenance._git_environment()
    assert env["GIT_CONFIG_GLOBAL"] != "injected"
    assert env["GIT_TERMINAL_PROMPT"] == "0" and env["PATH"] == "/usr/bin:/bin"
    assert not any(key in env for key in ("GIT_CONFIG_COUNT", "GIT_DIR", "GIT_SSL_NO_VERIFY",
                                         "PYTHONPATH", "LD_PRELOAD"))
