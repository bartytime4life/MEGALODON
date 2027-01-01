"""Copied package commands keep the dashboard interpreter and quote paths."""

import json
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
from unittest.mock import Mock

import pytest

from megalodon import dashboard, dashboard_commands as commands
from megalodon.dashboard_tool_assets import LIFECYCLE_JS


def test_commands_preserve_virtualenv_and_ignore_terminal_directory(monkeypatch):
    # Resolving the executable symlink would lose the selected virtualenv.
    executable = "/private/operator's env $(touch NEVER)/bin/python"
    checkout = Path("/private/reviewed checkout ' $(touch NEVER)")
    monkeypatch.setattr(commands.sys, "platform", "linux")
    monkeypatch.setattr(commands.sys, "executable", executable)
    monkeypatch.setattr(commands, "_source_checkout", lambda: checkout)
    result = commands.local_python_lifecycle()
    for tool, package in (("core", "megalodon-defense"), ("scapy", "scapy")):
        assert shlex.split(result[tool]["verify"]) == [executable, "-m", "pip", "show", package]
        assert shlex.split(result[tool]["uninstall"]) == [executable, "-m", "pip", "uninstall", package]
    assert shlex.split(result["core"]["reinstall"]) == [
        executable, "-m", "pip", "install", "--force-reinstall", "--no-deps",
        "--editable", str(checkout),
    ]
    assert shlex.split(result["scapy"]["reinstall"]) == [
        executable, "-m", "pip", "install", "--force-reinstall", "scapy>=2.5,<3",
    ]
    assert shlex.split(commands.local_companion_command()) == [
        "env", f"MEGALODON_PYTHON={executable}", str(checkout / "scripts/manage-companion.sh"),
    ]
    assert commands.local_account_commands() is None
    monkeypatch.setattr(commands, "local_hud_launch", lambda: {"mode": "desktop", "command": "/private/megalodon-hud"})
    assert {action: shlex.split(command) for action, command in commands.local_account_commands().items()} == {
        action: [executable, "-m", "megalodon.local_install", "password", action]
        for action in ("set", "status")
    }
    monkeypatch.setattr(commands, "_source_checkout", lambda: None)
    assert shlex.split(commands.local_companion_command()) == [
        executable, "-I", "-m", "megalodon.tool_setup",
    ]


@pytest.mark.parametrize("executable", ["", "python3", "/tmp/bad\npython", "/tmp/bad\x00python", "/" + "x" * 4096])
def test_invalid_interpreter_is_not_copied(monkeypatch, executable):
    monkeypatch.setattr(commands.sys, "platform", "linux")
    monkeypatch.setattr(commands.sys, "executable", executable)
    monkeypatch.setattr(commands, "_source_checkout", lambda: pytest.fail("Unexpected discovery"))
    assert commands.local_python_lifecycle() is None
    assert commands.local_companion_command() is None
    assert commands.local_account_commands() is None


def test_linux_commands_are_not_offered_on_windows(monkeypatch):
    monkeypatch.setattr(commands.sys, "platform", "win32")
    monkeypatch.setattr(commands, "_source_checkout", lambda: pytest.fail("Unexpected discovery"))
    assert commands.local_python_lifecycle() is None
    assert commands.local_account_commands() is None


@pytest.mark.parametrize("content", [
    None, b"invalid TOML", b"project = []", b'[project]\nname = "other-project"',
    b"#" + b"x" * 65536, b"\xff",
])
def test_no_guessed_reinstall_for_unidentified_checkout(tmp_path, monkeypatch, content):
    monkeypatch.setattr(commands, "__file__", str(tmp_path / "megalodon/dashboard_commands.py"))
    monkeypatch.setattr(commands.sys, "platform", "linux")
    monkeypatch.setattr(commands.sys, "executable", "/private/env/bin/python")
    if content is not None:
        (tmp_path / "pyproject.toml").write_bytes(content)
    assert commands._source_checkout() is None
    assert commands.local_python_lifecycle()["core"]["reinstall"] is None


def test_checkout_comes_from_package_location_not_cwd(tmp_path, monkeypatch):
    checkout = tmp_path / "source"
    checkout.mkdir()
    (checkout / "pyproject.toml").write_text('[project]\nname = "megalodon-defense"\n')
    monkeypatch.setattr(commands, "__file__", str(checkout / "megalodon/dashboard_commands.py"))
    monkeypatch.chdir(tmp_path)
    assert commands._source_checkout() == checkout


def test_hud_relaunch_uses_serving_interpreter_and_shell_quotes_it(monkeypatch):
    executable = "/private/operator's env $(touch NEVER)/bin/python"
    monkeypatch.setattr(commands.sys, "executable", executable)
    monkeypatch.delenv("MEGALODON_INSTALL_MODE", raising=False)
    monkeypatch.delenv("MEGALODON_LAUNCHER_PATH", raising=False)
    monkeypatch.setattr(commands, "_source_checkout", lambda: None)
    launch = commands.local_hud_launch()
    assert launch["mode"] == "source"
    assert shlex.split(launch["command"]) == [executable, "-m", "megalodon", "hud"]


def test_source_relaunch_runs_reviewed_checkout_from_another_directory(tmp_path, monkeypatch):
    checkout = tmp_path / "reviewed checkout ' $(touch NEVER)"
    launcher = checkout / "scripts/start-local.sh"
    launcher.parent.mkdir(parents=True)
    shutil.copyfile(Path(__file__).parents[1] / "scripts/start-local.sh", launcher)
    launcher.chmod(0o700)
    package = checkout / "megalodon"
    package.mkdir()
    (package / "__init__.py").write_text("")
    # Exercise only the launcher's inert --check route, never a running HUD.
    (package / "local_setup.py").write_text(
        "from pathlib import Path\nimport json, sys\n"
        "print(json.dumps({'cwd': str(Path.cwd()), 'python': sys.executable}))\n"
    )
    executable = tmp_path / "operator's env $(touch NEVER)" / "bin/python"
    executable.parent.mkdir(parents=True)
    executable.symlink_to(sys.executable)
    monkeypatch.setattr(commands.sys, "platform", "linux")
    monkeypatch.setattr(commands.sys, "executable", str(executable))
    monkeypatch.setattr(commands, "_source_checkout", lambda: checkout)
    monkeypatch.delenv("MEGALODON_INSTALL_MODE", raising=False)
    other = tmp_path / "new terminal"
    other.mkdir()
    monkeypatch.chdir(other)
    launch = commands.local_hud_launch()
    assert launch["mode"] == "source"
    assert shlex.split(launch["command"]) == [
        "env", f"MEGALODON_PYTHON={executable}", str(launcher),
    ]
    result = subprocess.run(
        [*shlex.split(launch["command"]), "--check"], cwd=other,
        capture_output=True, text=True, timeout=10, check=True,
    )
    assert json.loads(result.stdout) == {"cwd": str(checkout), "python": str(executable)}
    assert not (checkout / "NEVER").exists()
    assert not (other / "NEVER").exists()


@pytest.mark.parametrize("kind", ["missing", "directory", "symlink", "not_executable"])
def test_source_relaunch_refuses_missing_or_unsafe_checkout_launcher(tmp_path, monkeypatch, kind):
    checkout = tmp_path / "checkout"
    launcher = checkout / "scripts/start-local.sh"
    launcher.parent.mkdir(parents=True)
    if kind == "directory":
        launcher.mkdir()
    elif kind == "symlink":
        target = tmp_path / "different-launcher"
        target.write_text("#!/bin/sh\n")
        target.chmod(0o700)
        launcher.symlink_to(target)
    elif kind == "not_executable":
        launcher.write_text("#!/bin/sh\n")
        launcher.chmod(0o600)
    monkeypatch.setattr(commands.sys, "platform", "linux")
    monkeypatch.setattr(commands, "_source_checkout", lambda: checkout)
    monkeypatch.delenv("MEGALODON_INSTALL_MODE", raising=False)
    assert commands.local_hud_launch() == {"mode": "source", "command": ""}


def test_desktop_hud_relaunch_accepts_only_a_real_absolute_launcher(tmp_path, monkeypatch):
    launcher = tmp_path / "bin" / "megalodon-hud"
    launcher.parent.mkdir()
    launcher.write_text("#!/bin/sh\n")
    monkeypatch.setenv("MEGALODON_INSTALL_MODE", "desktop")
    monkeypatch.setenv("MEGALODON_LAUNCHER_PATH", str(launcher))
    assert commands.local_hud_launch() == {
        "mode": "desktop", "command": shlex.join([str(launcher)]),
    }
    launcher.unlink()
    assert commands.local_hud_launch()["mode"] == "source"


def test_startup_captures_local_commands_and_shared_assets_remain_generic(monkeypatch):
    node = shutil.which("node")
    if not node:
        pytest.skip("Node required for emitted command verification")
    snapshots = []
    local = {
        "core": {"verify": "'/private/env/bin/python' -m pip show megalodon-defense", "reinstall": None},
        "scapy": {"verify": "'/private/env/bin/python' -m pip show scapy"},
    }
    def snapshot():
        snapshots.append(1)
        return local
    monkeypatch.setattr(dashboard, "local_python_lifecycle", snapshot)
    monkeypatch.setattr(
        dashboard,
        "local_hud_launch",
        lambda: {"mode": "source", "command": "'/private/env/bin/python' -m megalodon hud"},
    )
    server = Mock()
    factory = Mock(return_value=server)
    monkeypatch.setattr(dashboard, "ThreadingHTTPServer", factory)
    monkeypatch.setattr(dashboard, "_show_http_read_password", lambda _: None)
    dashboard.serve(object(), "127.0.0.1", 8787)
    handler = factory.call_args.args[1]
    script = handler.javascript.decode()
    assert handler.host_telemetry is None
    assert "const localPcCountersAvailable = false;" in script
    assert script.startswith(
        "const localHudLaunch = {\"mode\": \"source\", \"command\": \"'/private/env/bin/python' -m megalodon hud\"};\n"
    )
    start = script.index("const localPythonLifecycle = ")
    end = script.index("const readinessToolIds", start)
    harness = script[start:end] + "\nconsole.log(JSON.stringify([resolveLifecycle('core'), resolveLifecycle('scapy'), resolveLifecycle('tshark')]));"
    result = subprocess.run([node, "-e", harness], capture_output=True, text=True, check=True, timeout=5)
    core, scapy, tshark = json.loads(result.stdout)
    assert core["verify"] == local["core"]["verify"]
    assert core["reinstall"] is None
    assert scapy["verify"] == local["scapy"]["verify"]
    assert tshark["verify"] == "test -x /usr/bin/tshark && /usr/bin/tshark --version"
    assert snapshots == [1]
    assert "const localPythonLifecycle = null;" in LIFECYCLE_JS
    assert "/private/env/bin/python" not in LIFECYCLE_JS
    # Served bytes belong to this startup and do not change with later state.
    local["core"]["verify"] = "changed"
    assert handler.javascript.decode() == script


def test_command_asset_route_serves_startup_snapshot(monkeypatch):
    handler = object.__new__(dashboard.DashboardHandler)
    handler.path = "/assets/dashboard.js"
    handler.javascript = b"/* synthetic startup snapshot */"
    monkeypatch.setattr(handler, "_has_expected_host", lambda: True)
    send = Mock()
    monkeypatch.setattr(handler, "_send", send)
    monkeypatch.setattr(dashboard, "local_python_lifecycle", lambda: pytest.fail("Request must not rediscover paths"))
    handler.do_GET()
    send.assert_called_once_with(200, "text/javascript; charset=utf-8", handler.javascript)


def test_generic_script_is_lazy_and_shared_across_direct_handlers(monkeypatch):
    # serve() supplies its own launch-specific bytes. Only bare handlers need this fallback.
    assert not isinstance(vars(dashboard.DashboardHandler)["javascript"], bytes)
    script = dashboard.DASHBOARD_JS.encode()
    monkeypatch.setattr(dashboard, "local_python_lifecycle", lambda: pytest.fail("unexpected discovery"))
    first = object.__new__(dashboard.DashboardHandler)
    second = object.__new__(dashboard.DashboardHandler)
    assert first.javascript == script
    assert second.javascript is first.javascript is dashboard.DashboardHandler.javascript
