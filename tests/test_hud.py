"""First-launch HUD acceptance: missing data is unavailable, never fabricated."""
from http.client import HTTPConnection
from http.server import ThreadingHTTPServer
import json
from pathlib import Path
import subprocess
from threading import Thread

import pytest

from megalodon import cli, dashboard, dashboard_traffic, readiness, runtime_status
from megalodon.config import Settings
from megalodon.storage import DashboardStore, StorageSchemaError, Store


def test_setup_panel_describes_opt_in_hud_sign_in():
    from megalodon.dashboard_setup import SETUP_HTML

    assert "opens without sign-in" in SETUP_HTML
    assert "--require-sign-in" in SETUP_HTML
    assert "reusable password" in SETUP_HTML
    assert "The default password is shown at launch" not in SETUP_HTML


def test_hud_launch_without_store_never_creates_files(tmp_path, monkeypatch):
    path = tmp_path / "missing" / "audit.db"
    monkeypatch.setattr(cli, "_load", lambda _: Settings(db_path=path))
    observed = []

    def serve(reader, host, port, **kwargs):
        observed.append(kwargs)
        assert isinstance(reader, dashboard.UnconfiguredDashboardReader)
        assert (host, port) == ("127.0.0.1", 8797)
        for method in (reader.summary, reader.recent, reader.ingestion_runs, reader.traffic):
            with pytest.raises(StorageSchemaError):
                method()

    monkeypatch.setattr(dashboard, "serve", serve)
    assert cli._dashboard(cli.build_parser().parse_args(["hud"])) == 0
    assert observed[0]["inspect_tools"] is True
    assert observed[0]["source_available"] is False
    assert not path.parent.exists()


def test_hud_discards_inherited_capabilities_before_starting_workers(tmp_path, monkeypatch):
    from megalodon import process_privileges
    events = []
    monkeypatch.setattr(cli, "_load", lambda _: Settings(db_path=tmp_path / "missing.db"))
    monkeypatch.setattr(process_privileges, "drop_inherited_capabilities", lambda: events.append("discard"))
    monkeypatch.setattr(dashboard, "validate_tool_management_mode", lambda *a, **k: events.append("validate"))
    monkeypatch.setattr(dashboard, "serve", lambda *a, **k: events.append("serve"))
    assert cli._dashboard(cli.build_parser().parse_args(["hud"])) == 0
    assert events == ["discard", "validate", "serve"]
    events.clear()
    monkeypatch.setattr(process_privileges, "drop_inherited_capabilities", lambda: (_ for _ in ()).throw(OSError("capability error")))
    assert cli._dashboard(cli.build_parser().parse_args(["hud"])) == 2
    assert events == []


def test_hud_existing_store_uses_read_only_reader(tmp_path):
    path = tmp_path / "private" / "audit.db"
    with Store(path):
        pass
    before = path.read_bytes()
    with cli._dashboard_reader(path, allow_missing=True) as reader:
        assert isinstance(reader, DashboardStore)
        assert reader.summary()["events"] == 0
    assert path.read_bytes() == before


@pytest.mark.parametrize("reason", ["UNSAFE_DIRECTORY", "SCHEMA_MISMATCH", "UNSAFE_DATABASE", "BUSY", "AMBIGUOUS_PATH"])
def test_first_launch_does_not_suppress_store_refusals(monkeypatch, reason):
    def refuse(_):
        raise StorageSchemaError("DASHBOARD_STORE:" + reason)
    monkeypatch.setattr(dashboard_traffic, "TrafficDashboardStore", refuse)
    with pytest.raises(StorageSchemaError, match=reason):
        with cli._dashboard_reader(Path("unused"), allow_missing=True):
            pytest.fail("Unsafe source accepted")


def test_hud_startup_finds_private_zeek_prefix_without_running_it(tmp_path, monkeypatch):
    home = tmp_path / "home"
    binary = home / ".local/zeek-8.0.10/bin/zeek"
    binary.parent.mkdir(parents=True)
    marker = tmp_path / "unexpected-execution"
    binary.write_text(f"#!/bin/sh\ntouch '{marker}'\n", encoding="utf-8")
    binary.chmod(0o700)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("PATH", str(tmp_path / "empty-path"))
    monkeypatch.setattr(readiness, "runtime_platform", lambda: "linux")
    monkeypatch.setattr(runtime_status, "runtime_report", lambda: {"runtime": "checked"})

    path_only = readiness.readiness_report()
    assert next(tool for tool in path_only["tools"] if tool["id"] == "zeek")["status"] == "not_found"
    receipt = json.loads(dashboard.setup_snapshot(inspect_tools=True))
    assert receipt["readiness"]["schema"] == "megalodon-tool-readiness-v3"
    assert receipt["readiness"]["probe_mode"] == "known_install_presence"
    assert next(tool for tool in receipt["readiness"]["tools"] if tool["id"] == "zeek")["status"] == "executable_found"
    assert receipt["runtime"] == {"runtime": "checked"}
    assert not marker.exists()


def test_setup_receipt_is_cached_and_http_cannot_trigger_probes(monkeypatch):
    calls = []
    def check():
        calls.append(1)
        return {"test": "startup only"}
    monkeypatch.setattr(readiness, "local_readiness_report", check)
    monkeypatch.setattr(runtime_status, "runtime_report", lambda: calls.append(2) or {"runtime": "startup only"})
    snapshot = dashboard.setup_snapshot(inspect_tools=True, source_available=False)
    handler = type("HudTestHandler", (dashboard.DashboardHandler,), {
        "setup_evidence": snapshot, "store": dashboard.UnconfiguredDashboardReader(),
    })
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = Thread(target=server.serve_forever, kwargs={"poll_interval": .01}, daemon=True)
    thread.start()
    try:
        for target, method, expected in [
            ("/api/setup", "GET", 200), ("/api/setup", "GET", 200),
            ("/api/setup?refresh=true", "GET", 400), ("/api/setup", "POST", 405),
            ("/api/summary", "GET", 503), ("/api/events", "GET", 503),
        ]:
            conn = HTTPConnection("127.0.0.1", server.server_port, timeout=2)
            conn.request(method, target)
            response = conn.getresponse(); body = response.read(); conn.close()
            assert response.status == expected
            assert response.getheader("Cache-Control") == "no-store"
            if expected == 200:
                assert body == snapshot
                assert json.loads(body)["source_status"] == "not_configured"
        assert calls == [1, 2]
    finally:
        server.shutdown(); server.server_close(); thread.join(timeout=2)


def test_ordinary_dashboard_setup_performs_no_readiness_check(monkeypatch):
    monkeypatch.setattr(readiness, "local_readiness_report", lambda: pytest.fail("Unexpected tool inspection"))
    monkeypatch.setattr(runtime_status, "runtime_report", lambda: pytest.fail("Unexpected runtime inspection"))
    receipt = json.loads(dashboard.setup_snapshot())
    assert receipt["schema"] == "dashboard-setup-v2"
    assert receipt["readiness"] is None
    assert receipt["runtime"] is None


def test_launch_builder_quotes_paths_and_rejects_incomplete_values():
    import shutil
    from megalodon.dashboard_setup import SETUP_JS
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node required for command builder")
    start = SETUP_JS.index("function hudLaunchCommand")
    end = SETUP_JS.index("function renderLaunchHelp", start)
    harness = SETUP_JS[start:end] + r'''
const assert = require('node:assert/strict');
const localHudLaunch = {mode: 'source', command: "'/tmp/reviewed checkout/.venv/bin/python' -m megalodon hud"};
assert.equal(hudLaunchCommand({}), localHudLaunch.command);
assert.equal(hudLaunchCommand({port: ''}), localHudLaunch.command);
for (const port of ['1', '8788', '65535']) assert.equal(hudLaunchCommand({port}), `${localHudLaunch.command} --port ${port}`);
assert.equal(hudLaunchCommand({port: '00080'}), localHudLaunch.command + ' --port 80');
for (const port of ['0', '65536', '100000', '-1', '+80', '8.5', '1e3', ' 80', '80 ', '80\n', '80;touch NEVER', '$(touch NEVER)', null, true, 80, {}, []]) {
  assert.throws(() => hudLaunchCommand({port}), /local port/);
}
assert.throws(() => hudLaunchCommand({offline: 'relative/path'}));
assert.throws(() => hudLaunchCommand({config: '/tmp/a\nb'}));
console.log(hudLaunchCommand({offline: "/tmp/one ' $(touch NEVER_EXECUTE)"}));
'''
    result = subprocess.run([node, "-e", harness], text=True, capture_output=True, timeout=5, check=True)
    import shlex
    assert shlex.split(result.stdout.strip()) == ["/tmp/reviewed checkout/.venv/bin/python", "-m", "megalodon", "hud", "--offline-run", "/tmp/one ' $(touch NEVER_EXECUTE)"]


def test_explicit_settings_override_wins_over_installed_launcher_default():
    from megalodon.cli import build_parser

    args = build_parser().parse_args(
        ["hud", "--config", "/tmp/installed.toml", "--config", "/tmp/override.toml"]
    )
    assert args.config == "/tmp/override.toml"


@pytest.mark.parametrize("extra, expected_disabled, expected_sign_in", [
    (["--no-auto-companions"], True, False),
    (["--require-sign-in"], False, True),
    (["--no-auto-companions", "--require-sign-in"], True, True),
])
def test_explicit_session_uses_selected_settings_port_and_flags(tmp_path, monkeypatch, extra, expected_disabled, expected_sign_in):
    config = tmp_path / "selected settings.toml"
    database = tmp_path / "private" / "selected.db"
    config.write_text(f'[app]\ndb_path = {json.dumps(str(database))}\n[dashboard]\nport = 8787\n')
    # The selected store is disposable; opening first-launch UI must not create it.
    observed = []
    monkeypatch.setattr(dashboard, "serve", lambda *args, **kwargs: observed.append((args, kwargs)))
    from contextlib import contextmanager

    @contextmanager
    def reader(path, *, allow_missing):
        assert path == database and allow_missing
        yield dashboard.UnconfiguredDashboardReader()

    monkeypatch.setattr(cli, "_dashboard_reader", reader)
    args = cli.build_parser().parse_args(["hud", "--config", str(config), "--port", "8798", *extra])
    assert cli._dashboard(args) == 0
    positional, options = observed[0]
    assert positional[1:] == ("127.0.0.1", 8798)
    assert (options["companion_config"] is None) == expected_disabled
    assert options["require_sign_in"] is expected_sign_in
    assert options["source_available"] is False
    assert not database.exists()


@pytest.mark.parametrize("option, what, content", [
    ("database", "findings database", b"not a database " * 500),
    ("--config", "settings file", b'[dashboard]\nport = "x"\n'),
    ("--config", "", b"[dashboard\n"),
    ("--companion-config", "companion settings file", b'{"a":'),
    ("--offline-run", "offline run", b"{"),
    ("--geoip-db", "location database", b"junk")])
def test_a_file_that_keeps_the_hud_from_starting_is_named(tmp_path, monkeypatch, capsys, option, what, content):
    monkeypatch.setattr(dashboard, "serve", lambda *a, **k: pytest.fail("the HUD started"))
    monkeypatch.setenv("HOME", str(tmp_path))
    folder = tmp_path / "private"
    folder.mkdir(mode=0o700)
    damaged = folder / "damaged"
    damaged.write_bytes(content)
    damaged.chmod(0o600)
    argv = ["hud"] + ([] if option == "database" else [option, str(damaged)])
    settings = folder / "settings.toml"
    settings.write_text(f'[app]\ndb_path = "{damaged if option == "database" else folder / "none.db"}"\n')
    if option != "--config":
        argv += ["--config", str(settings)]
    with pytest.raises(SystemExit) as done:
        cli.main(argv)
    said = capsys.readouterr().err
    assert done.value.code == 2 and str(damaged) in said and what in said
    assert "Traceback" not in said and damaged.read_bytes() == content


def test_an_error_while_the_hud_runs_does_not_blame_a_file(tmp_path, monkeypatch, capsys):
    path = tmp_path / "private" / "audit.db"
    with Store(path):
        pass
    settings = tmp_path / "settings.toml"
    settings.write_text(f'[app]\ndb_path = "{path}"\n')
    monkeypatch.setenv("HOME", str(tmp_path))

    def fail(*_args, **_options):
        raise ValueError("the session ended")
    monkeypatch.setattr(dashboard, "serve", fail)
    with pytest.raises(SystemExit) as done:
        cli.main(["hud", "--config", str(settings)])
    assert done.value.code == 2 and capsys.readouterr().err == "megalodon: the session ended\n"
