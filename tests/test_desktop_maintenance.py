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


def test_missing_ensurepip_stops_update_before_staging(desktop, monkeypatch):
    def missing():
        desktop[2].append("preflight")
        raise local_install.InstallError("missing ensurepip")

    monkeypatch.setattr(local_install, "_require_venv_support", missing)
    _answers(monkeypatch, SHA, "UPDATE MEGALODON")
    assert local_install.main(["maintenance", "update"]) == 2
    assert desktop[2] == ["preflight"]


def test_exact_confirmed_uninstall_uses_existing_managed_removal(desktop, monkeypatch):
    monkeypatch.setattr(local_install, "_require_venv_support", lambda: pytest.fail("uninstall needs no venv"))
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


@pytest.fixture
def github(desktop, monkeypatch):
    desktop[1]["installed_at"] = "2026-12-01T00:00:00Z"
    run = dict(id=44, run_attempt=2, event="push", head_sha=SHA, head_branch="main",
               path=".github/workflows/ci.yml", status="completed", conclusion="success",
               created_at="2026-12-02T00:00:00Z")
    jobs = [dict(name=name, head_sha=SHA, run_id=44, run_attempt=2, status="completed",
                 conclusion="success") for name in ("test", "wheel-smoke")]
    replies = {
        "git/ref/heads/main": {"object": {"type": "commit", "sha": SHA}},
        f"actions/workflows/ci.yml/runs?branch=main&event=push&head_sha={SHA}&per_page=1": {"workflow_runs": [run]},
        "actions/runs/44/attempts/2/jobs?per_page=100": {"total_count": 2, "jobs": jobs},
    }
    monkeypatch.setattr(maintenance, "_github", replies.pop)
    return run, jobs, replies


@pytest.mark.parametrize("answer", ["", "N", "yes", "Y", "y"])
def test_guided_update_requires_explicit_confirmation(desktop, github, monkeypatch, answer):
    _answers(monkeypatch, "1", answer)
    assert maintenance.run_interactive("update") == 0
    assert not github[2]
    assert desktop[2] == (["lock", "stage", "prepare", "install", "unlock"] if answer.lower() == "y" else [])


@pytest.mark.parametrize("field,value", [
    ("event", "pull_request"), ("head_sha", "b" * 40), ("status", "queued"),
    ("conclusion", "failure"), ("path", "different.yml"), ("id", True), ("created_at", None),
])
def test_guided_update_rejects_unverified_runs(desktop, github, monkeypatch, field, value):
    github[0][field] = value
    _answers(monkeypatch, "1")
    assert maintenance.run_interactive("update") == 2
    assert desktop[2] == []


@pytest.mark.parametrize("field,value", [
    ("name", "test"), ("conclusion", "skipped"), ("run_attempt", 1),
    ("run_id", 45), ("head_sha", "b" * 40), ("status", "in_progress"),
])
def test_guided_update_needs_both_jobs_on_same_revision_and_attempt(desktop, github, monkeypatch, field, value):
    github[1][1][field] = value
    _answers(monkeypatch, "1")
    assert maintenance.run_interactive("update") == 2
    assert desktop[2] == []


def test_no_guided_offer_for_run_before_installation(desktop, github, monkeypatch):
    desktop[1]["installed_at"] = "2026-12-03T00:00:00Z"
    _answers(monkeypatch, "1")
    assert maintenance.run_interactive("update") == 0
    assert desktop[2] == []


def test_guided_update_rechecks_selection(desktop, github, monkeypatch):
    def answer(prompt):
        if "[y/N]" in prompt:
            desktop[1]["active_release"] = "changed"
            return "y"
        return "1"

    monkeypatch.setattr("builtins.input", answer)
    assert maintenance.run_interactive("update") == 2
    assert desktop[2] == ["lock", "unlock"]


@pytest.mark.parametrize("status,raw", [(302, b"{}"), (403, b"{}"), (200, b"[]"),
                                        (200, b"{"), (200, b" " * (512 * 1024) + b"{}")])
def test_github_check_refuses_redirect_errors_and_bad_data(monkeypatch, status, raw):
    from unittest.mock import MagicMock

    connection = MagicMock()
    response = connection.getresponse.return_value.__enter__.return_value
    response.status = status
    response.read.return_value = raw
    connect = MagicMock(return_value=connection)
    monkeypatch.setattr(maintenance.http.client, "HTTPSConnection", connect)
    with pytest.raises(local_install.InstallError):
        maintenance._github("git/ref/heads/main")
    connect.assert_called_once_with("api.github.com", timeout=10)
    connection.request.assert_called_once()
    assert connection.request.call_args.args == ("GET", "/repos/bartytime4life/MEGALODON/git/ref/heads/main")
    assert set(connection.request.call_args.kwargs["headers"]) == {"User-Agent", "Accept"}
    connection.close.assert_called_once()


@pytest.fixture
def ubuntu(desktop, monkeypatch):
    from megalodon import ubuntu_checks, ubuntu_update

    calls = desktop[2]
    monkeypatch.setattr(ubuntu_update, "is_ubuntu", lambda: True)
    monkeypatch.setattr(ubuntu_update, "upgrade_packages", lambda: calls.append("apt"))
    monkeypatch.setattr(ubuntu_checks, "verify_and_offer_models", lambda: calls.append("checks") or True)
    monkeypatch.setattr(local_install, "status", lambda paths: (0, {"selected_release": "test"}))
    monkeypatch.setattr(local_install, "_require_venv_support", lambda: None)
    return calls


@pytest.mark.parametrize("scope", ["y", "A"])
def test_ubuntu_sequence_reuses_verified_desktop(ubuntu, github, monkeypatch, scope):
    _answers(monkeypatch, scope, "Y")
    assert local_install.main(["maintenance", "ubuntu"]) == 0
    assert not github[2]
    install = ["lock", "stage", "prepare", "install", "unlock"]
    assert ubuntu == (["apt", *install, "checks"] if scope == "y" else install)


@pytest.mark.parametrize("selection", [("",), (SHA,), ("y", "n")])
def test_ubuntu_no_changes_on_cancel_or_custom_sha(ubuntu, github, monkeypatch, selection):
    _answers(monkeypatch, *selection)
    assert maintenance.run_interactive("ubuntu") == 0
    assert not ubuntu
    if len(selection) == 1:
        assert len(github[2]) == 3


def test_ubuntu_failed_ci_stops_before_apt(ubuntu, github, monkeypatch):
    github[1][1]["conclusion"] = "failure"
    _answers(monkeypatch, "y")
    assert maintenance.run_interactive("ubuntu") == 2
    assert not ubuntu


def test_ubuntu_no_newer_build_can_still_verify(ubuntu, github, monkeypatch):
    github[0]["created_at"] = "2026-11-01T00:00:00Z"
    _answers(monkeypatch, "y")
    assert maintenance.run_interactive("ubuntu") == 0
    assert ubuntu == ["apt", "checks"]


def test_ubuntu_changed_selection_stops_before_build(ubuntu, desktop, github, monkeypatch):
    from megalodon import ubuntu_update

    monkeypatch.setattr(ubuntu_update, "upgrade_packages", lambda: desktop[1].update(active_release="changed"))
    _answers(monkeypatch, "y", "y")
    assert maintenance.run_interactive("ubuntu") == 2
    assert ubuntu == ["lock", "unlock"]


def test_mac_uses_same_main_and_package_gate_without_install_date(github):
    assert maintenance._tested_main() == SHA
    assert not github[2]


def test_mac_refuses_failed_wheel_without_install_date(github):
    github[1][1]["conclusion"] = "failure"
    with pytest.raises(local_install.InstallError, match="wheel-smoke"):
        maintenance._tested_main()
