"""Loopback-only startup tests; unsafe addresses never reach a socket."""
from __future__ import annotations

import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import errno
from http.client import HTTPConnection
from http.server import ThreadingHTTPServer
import json
import os
import re
import select
import socket
import sys
from threading import Event, Thread
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from megalodon import cli, dashboard, dashboard_traffic, local_install
from megalodon import offline_projection
from megalodon.hud_password import PasswordVerifier
from megalodon.storage import DashboardStore, StorageSchemaError, Store


INVALID_HOSTS = (
    "0.0.0.0", "192.168.1.1", "8.8.8.8", "::", "::1", "0:0:0:0:0:0:0:1",
    "::ffff:127.0.0.1", "::1%lo", "fe80::1%eth0", "localhost.", "LOCALHOST",
    "example.invalid", "127.1", "2130706433", "0x7f000001", "127.00.0.1",
    " 127.0.0.1", "127.0.0.1\n", "127.0.0.1\x00", "", "x" * 1000,
    None, True, 2130706433, b"127.0.0.1", [], {},
)


def _forbidden(*args, **kwargs):
    raise AssertionError("startup crossed a forbidden boundary")


@pytest.mark.parametrize("deny_interfaces", [False, True], ids=["normal", "restricted"])
def test_occupied_port_refuses_before_collection_or_browser_open(
    monkeypatch, capsys, tmp_path, deny_interfaces
):
    from megalodon.config import Settings

    @contextmanager
    def reader(*args, **kwargs):
        yield dashboard.UnconfiguredDashboardReader()

    monkeypatch.setattr(cli, "_load", lambda _: Settings())
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(cli, "_dashboard_reader", reader)
    monkeypatch.setattr(dashboard, "setup_snapshot", lambda **kwargs: b"{}")
    monkeypatch.setattr(dashboard.CompanionAutomation, "start", _forbidden)
    monkeypatch.setattr(dashboard.webbrowser, "open_new_tab", _forbidden)
    if deny_interfaces:
        if not dashboard._tool_management_user():
            pytest.skip("Setup requires an ordinary Linux user")
        denied = Mock(side_effect=PermissionError("Interface list unavailable"))
        monkeypatch.setattr(socket, "if_nameindex", denied)
    with socket.socket() as occupied:
        occupied.bind(("127.0.0.1", 0))
        occupied.listen(1)
        port = occupied.getsockname()[1]
        # Darwin refuses the full HUD before it reaches the listener.
        command = "dashboard" if sys.platform == "darwin" else "hud"
        args = cli.build_parser().parse_args([command, "--port", str(port), "--open-browser"])
        assert cli._dashboard(args) == 2
        if deny_interfaces:
            denied.assert_called()
        # The original listener is still present, with no replacement or stop.
        with socket.create_connection(("127.0.0.1", port), timeout=1):
            pass
    error = capsys.readouterr().err
    assert "did not apply the requested settings or start companion collection" in error
    assert "Existing sessions keep their settings" in error
    assert "--port 8798" in error
    assert "port under [dashboard] in settings.toml" in error


@pytest.mark.parametrize("failure, expected_code, message", (
    (KeyboardInterrupt(), 0, "dashboard stopped"),
    (OSError(errno.EADDRINUSE, "Address already in use"), 2, "--port 8798"),
))
def test_manual_dashboard_exit_closes_reader(monkeypatch, capsys, failure, expected_code, message):
    closed = []

    @contextmanager
    def reader(*args, **kwargs):
        try:
            yield dashboard.UnconfiguredDashboardReader()
        finally:
            closed.append(True)

    def serve(*args, **kwargs):
        raise failure

    monkeypatch.setattr(cli, "_dashboard_reader", reader)
    monkeypatch.setattr(dashboard, "serve", serve)
    command = "dashboard" if sys.platform == "darwin" else "hud"
    assert cli._dashboard(cli.build_parser().parse_args([command])) == expected_code
    result = capsys.readouterr()
    assert message in result.out + result.err
    assert "Traceback" not in result.err
    assert closed == [True]


@pytest.mark.parametrize("host", INVALID_HOSTS)
@pytest.mark.parametrize("allow_remote", (False, True))
def test_unsafe_bind_never_constructs_server(monkeypatch, host, allow_remote):
    monkeypatch.setattr(dashboard, "ThreadingHTTPServer", _forbidden)
    with pytest.raises(ValueError, match="loopback") as error:
        dashboard.serve(None, host, 8787, allow_remote=allow_remote)
    assert len(str(error.value)) < 100


@pytest.mark.parametrize("override", (True, 1, 0, None, "false", [], {}))
def test_legacy_or_type_confused_override_is_a_refusal(monkeypatch, override):
    monkeypatch.setattr(dashboard, "ThreadingHTTPServer", _forbidden)
    with pytest.raises(ValueError, match="no longer supported"):
        dashboard.serve(None, "127.0.0.1", 8787, allow_remote=override)


@pytest.mark.parametrize("host, expected", (
    ("localhost", "127.0.0.1"), ("127.0.0.1", "127.0.0.1"),
    ("127.0.0.2", "127.0.0.2"), ("127.255.255.254", "127.255.255.254"),
))
def test_loopback_server_gets_numeric_host_and_closes(monkeypatch, host, expected):
    server = Mock()
    server.serve_forever.side_effect = KeyboardInterrupt
    factory = Mock(return_value=server)
    monkeypatch.setattr(dashboard, "ThreadingHTTPServer", factory)
    monkeypatch.setattr(dashboard, "_show_http_read_password", lambda _: None)
    import socket
    monkeypatch.setattr(socket, "getaddrinfo", _forbidden)
    monkeypatch.setattr(socket, "gethostbyname", _forbidden)
    store = object()
    with pytest.raises(KeyboardInterrupt):
        dashboard.serve(store, host, 8787, offline_summary={}, refresh_seconds=12, event_limit=25)
    address, handler = factory.call_args.args
    assert address == (expected, 8787)
    assert handler.store is store
    assert handler.offline_summary == {}
    assert handler.refresh_seconds == 12
    assert handler.event_limit == 25
    assert handler.http_read_password is None
    assert handler.http_session_token is None
    server.server_close.assert_called_once_with()


def test_chosen_password_reaches_bound_handler_without_a_random_secret(monkeypatch):
    verifier = PasswordVerifier.from_password("synthetic private phrase 123")
    server = Mock()
    server.serve_forever.side_effect = KeyboardInterrupt
    factory = Mock(return_value=server)
    notice = Mock()
    monkeypatch.setattr(dashboard, "ThreadingHTTPServer", factory)
    monkeypatch.setattr(dashboard, "_show_http_read_password", notice)
    with pytest.raises(KeyboardInterrupt):
        dashboard.serve(object(), "127.0.0.1", 8787, http_password_verifier=verifier)
    handler = factory.call_args.args[1]
    assert handler.http_read_password is None
    assert handler.http_password_verifier is verifier
    notice.assert_called_once_with(None)
    server.server_close.assert_called_once_with()


def test_opt_in_sign_in_generates_a_private_launch_password(monkeypatch):
    server = Mock()
    server.serve_forever.side_effect = KeyboardInterrupt
    factory = Mock(return_value=server)
    notice = Mock()
    monkeypatch.setattr(dashboard, "ThreadingHTTPServer", factory)
    monkeypatch.setattr(dashboard, "_show_http_read_password", notice)
    with pytest.raises(KeyboardInterrupt):
        dashboard.serve(object(), "127.0.0.1", 8787, require_sign_in=True)
    handler = factory.call_args.args[1]
    assert isinstance(handler.http_read_password, str)
    assert len(handler.http_read_password) == 12
    assert len(handler.http_session_token) >= 32
    notice.assert_called_once_with(handler.http_read_password)
    server.server_close.assert_called_once_with()


def test_browser_opens_only_after_loopback_server_binds(monkeypatch):
    server = Mock()
    opener_started = Event()
    server_started = Event()
    opener_finished = Event()

    def open_tab(url):
        assert url == "http://127.0.0.1:8787/"
        opener_started.set()
        assert server_started.wait(2), "browser opener blocked the HTTP server"
        opener_finished.set()
        return True

    def serve_forever():
        assert opener_started.wait(2)
        server_started.set()
        raise KeyboardInterrupt

    server.serve_forever.side_effect = serve_forever
    factory = Mock(return_value=server)
    monkeypatch.setattr(dashboard, "ThreadingHTTPServer", factory)
    monkeypatch.setattr(dashboard, "_show_http_read_password", lambda _: None)
    monkeypatch.setattr(dashboard.webbrowser, "open_new_tab", open_tab)
    with pytest.raises(KeyboardInterrupt):
        dashboard.serve(object(), "127.0.0.1", 8787, open_browser=True)
    assert factory.call_count == 1
    assert opener_finished.wait(2)
    server.server_close.assert_called_once_with()


def test_launch_password_is_restricted_to_a_terminal(monkeypatch):
    writes = []
    with monkeypatch.context() as patch:
        patch.setattr(dashboard.sys, "stdout", SimpleNamespace(fileno=lambda: 7))
        patch.setattr(dashboard.os, "isatty", lambda fd: False)
        patch.setattr(dashboard.os, "write", lambda *_: pytest.fail("secret reached redirected output"))
        with pytest.raises(ValueError, match="interactive terminal"):
            dashboard._show_http_read_password("private-launch-password")
        patch.setattr(dashboard.os, "isatty", lambda fd: fd == 7)
        patch.setattr(dashboard.os, "write", lambda fd, data: writes.append((fd, data)) or len(data))
        dashboard._show_http_read_password("private-launch-password")
    assert writes == [(7, b"MEGALODON local dashboard sign-in password: private-launch-password\n")]


def test_chosen_password_notice_never_prints_a_secret(monkeypatch):
    writes = []
    monkeypatch.setattr(dashboard.sys, "stdout", SimpleNamespace(fileno=lambda: 7))
    monkeypatch.setattr(dashboard.os, "isatty", lambda fd: fd == 7)
    monkeypatch.setattr(dashboard.os, "write", lambda fd, data: writes.append(data) or len(data))
    dashboard._show_http_read_password(None)
    assert writes == [b"MEGALODON local dashboard sign-in password: your configured HUD password\n"]


@pytest.mark.parametrize("host, override", (
    ("0.0.0.0", False), ("0.0.0.0", True), ("127.0.0.1", True),
    ("localhost", True), ("::1", False), ("", False), (None, False),
))
def test_cli_refuses_before_store_report_or_server(monkeypatch, capsys, host, override):
    settings = SimpleNamespace(
        dashboard=SimpleNamespace(host="0.0.0.0", port=8787), db_path="not-opened",
    )
    monkeypatch.setattr(cli, "_load", lambda _: settings)
    monkeypatch.setattr(dashboard_traffic, "TrafficDashboardStore", _forbidden)
    monkeypatch.setattr(offline_projection, "load_offline_projection", _forbidden)
    monkeypatch.setattr(dashboard, "serve", _forbidden)
    args = argparse.Namespace(
        config="unused", host=host, port=None, allow_remote=override,
        offline_run="not-read", refresh_seconds=None, event_limit=None,
    )
    assert cli._dashboard(args) == 2
    result = capsys.readouterr()
    assert result.out == ""
    assert result.err.startswith("megalodon: dashboard requires")
    assert "not-read" not in result.err
    assert "not-opened" not in result.err


def test_disabled_cli_dashboard_refuses_before_projection_or_store(monkeypatch, capsys):
    settings = SimpleNamespace(
        dashboard=SimpleNamespace(
            host="127.0.0.1", port=8787, enabled=False
        ),
        db_path="not-opened",
    )
    monkeypatch.setattr(cli, "_load", lambda _: settings)
    monkeypatch.setattr(dashboard_traffic, "TrafficDashboardStore", _forbidden)
    monkeypatch.setattr(offline_projection, "load_offline_projection", _forbidden)
    monkeypatch.setattr(dashboard, "serve", _forbidden)
    args = argparse.Namespace(
        config="unused",
        host=None,
        port=None,
        allow_remote=False,
        offline_run="not-read",
        refresh_seconds=None,
        event_limit=None,
    )

    assert cli._dashboard(args) == 2
    result = capsys.readouterr()
    assert result.out == ""
    assert result.err == "megalodon: dashboard is disabled by configuration\n"


def test_cli_dashboard_uses_the_dedicated_reader(tmp_path, monkeypatch):
    path = tmp_path / "private" / "audit.db"
    with Store(path):
        pass
    settings = SimpleNamespace(
        dashboard=SimpleNamespace(
            host="127.0.0.1",
            port=8787,
            enabled=True,
            refresh_seconds=5,
            event_limit=50,
        ),
        db_path=path,
    )
    observed = {}

    def inspect(reader, *_args, **_kwargs):
        observed["reader"] = reader
        assert isinstance(reader, DashboardStore)
        assert reader.summary()["events"] == 0

    monkeypatch.setattr(cli, "_load", lambda _: settings)
    monkeypatch.setattr(dashboard, "serve", inspect)
    args = argparse.Namespace(
        config="unused",
        host=None,
        port=None,
        allow_remote=False,
        offline_run=None,
        refresh_seconds=None,
        event_limit=None,
    )

    assert cli._dashboard(args) == 0
    assert "reader" in observed


@pytest.mark.parametrize("require_sign_in", (False, True))
def test_installed_hud_loads_chosen_password_verifier_only_on_opt_in(tmp_path, monkeypatch, require_sign_in):
    settings_path = tmp_path / "settings.toml"
    settings = SimpleNamespace(
        dashboard=SimpleNamespace(host="127.0.0.1", port=8787, enabled=True, refresh_seconds=5, event_limit=50),
        db_path=tmp_path / "audit.db",
    )
    verifier = PasswordVerifier.from_password("synthetic private phrase 123")
    observed = {}

    @contextmanager
    def reader(*_args, **_kwargs):
        yield dashboard.UnconfiguredDashboardReader()

    monkeypatch.setattr(cli, "_load", lambda _: settings)
    monkeypatch.setattr(cli, "_dashboard_reader", reader)
    monkeypatch.setattr(local_install, "install_paths", lambda: SimpleNamespace(settings=settings_path))
    monkeypatch.setattr(local_install, "load_hud_password_verifier", lambda: verifier)
    monkeypatch.setattr(dashboard, "serve", lambda *_args, **kwargs: observed.update(kwargs))
    args = argparse.Namespace(
        config=settings_path, host=None, port=None, allow_remote=False,
        offline_run=None, refresh_seconds=None, event_limit=None,
        require_sign_in=require_sign_in,
    )
    assert cli._dashboard(args) == 0
    assert observed["http_password_verifier"] is (verifier if require_sign_in else None)
    assert observed["require_sign_in"] is require_sign_in


def test_cli_dashboard_missing_store_creates_nothing(tmp_path, monkeypatch, capsys):
    path = tmp_path / "missing" / "audit.db"
    settings = SimpleNamespace(
        dashboard=SimpleNamespace(
            host="127.0.0.1",
            port=8787,
            enabled=True,
            refresh_seconds=5,
            event_limit=50,
        ),
        db_path=path,
    )
    monkeypatch.setattr(cli, "_load", lambda _: settings)
    monkeypatch.setattr(dashboard, "serve", _forbidden)
    args = argparse.Namespace(
        config="unused",
        host=None,
        port=None,
        allow_remote=False,
        offline_run=None,
        refresh_seconds=None,
        event_limit=None,
    )

    assert cli._dashboard(args) == 2
    assert not path.parent.exists()
    assert str(path) not in capsys.readouterr().err


def test_parser_preserves_legacy_flag_for_explicit_refusal():
    args = cli.build_parser().parse_args(["dashboard", "--allow-remote"])
    assert args.allow_remote is True


def _host_request(server, values, path="/api/summary", authorizations=()):
    connection = HTTPConnection("127.0.0.1", server.server_port, timeout=2)
    connection.putrequest(
        "GET", path, skip_host=True, skip_accept_encoding=True
    )
    for value in values:
        connection.putheader("Host", value)
    for value in authorizations:
        connection.putheader("Authorization", value)
    connection.endheaders()
    response = connection.getresponse()
    body = json.loads(response.read())
    headers = dict(response.getheaders())
    connection.close()
    return response.status, body, headers


def test_launch_password_guards_private_reads_before_store_access():
    store = Mock()
    store.summary.return_value = {"events": 1}
    handler = type("AuthorizedDashboardHandler", (dashboard.DashboardHandler,), {
        "store": store, "http_read_password": "private-launch-password",
    })
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        host = f"127.0.0.1:{server.server_port}"
        for credentials in ((), ("Basic invalid!",), ("Basic " + base64.b64encode(b"megalodon:wrong").decode("ascii"),)):
            status, body, headers = _host_request(server, (host,), authorizations=credentials)
            assert status == 401
            assert body == {"error": "local dashboard sign-in required"}
            assert "WWW-Authenticate" not in headers
        assert not store.summary.called
        valid = "Basic " + base64.b64encode(b"megalodon:private-launch-password").decode("ascii")
        status, _, _ = _host_request(server, (host,), authorizations=(valid, valid))
        assert status == 401
        connection = HTTPConnection("127.0.0.1", server.server_port, timeout=2)
        try:
            # No body: this is refused before one is read, and Windows may then abort the connection, 401 and all.
            connection.request("POST", "/api/automation-preview", headers={"Host": host})
            response = connection.getresponse()
            assert response.status == 401
            response.read()
        finally:
            connection.close()
        status, body, _ = _host_request(server, (host,), authorizations=(valid,))
        assert status == 200
        assert body == store.summary.return_value
        store.summary.assert_called_once_with()
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_chosen_password_guards_private_reads_before_store_access():
    store = Mock()
    store.summary.return_value = {"events": 1}
    verifier = PasswordVerifier.from_password("synthetic private phrase 123")
    handler = type("ChosenPasswordHandler", (dashboard.DashboardHandler,), {
        "store": store, "http_read_password": None, "http_password_verifier": verifier,
    })
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        host = f"127.0.0.1:{server.server_port}"
        for supplied in (b"megalodon:wrong private phrase 123", b"other:synthetic private phrase 123"):
            auth = "Basic " + base64.b64encode(supplied).decode("ascii")
            status, _, _ = _host_request(server, (host,), authorizations=(auth,))
            assert status == 401
        assert not store.summary.called
        auth = "Basic " + base64.b64encode(b"megalodon:synthetic private phrase 123").decode("ascii")
        status, body, _ = _host_request(server, (host,), authorizations=(auth,))
        assert status == 200 and body == {"events": 1}
        store.summary.assert_called_once_with()
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_password_only_landing_page_and_session_guard_private_data():
    store = Mock()
    store.summary.return_value = {"events": 1}
    handler = type("SignInHandler", (dashboard.DashboardHandler,), {
        "store": store, "http_read_password": "twelve-chars",
        "http_session_token": "private-session-token",
        "login_lock": dashboard.Lock(), "login_failures": 0, "login_blocked_until": 0.0,
    })
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host = f"127.0.0.1:{server.server_port}"

    def request(method, path, body=None, headers=None):
        connection = HTTPConnection("127.0.0.1", server.server_port, timeout=2)
        try:
            connection.request(method, path, body=body, headers={"Host": host, **(headers or {})})
            response = connection.getresponse()
            return response.status, dict(response.getheaders()), response.read()
        finally:
            connection.close()

    try:
        status, headers, _ = request("GET", "/")
        assert status == 303 and headers["Location"] == "/sign-in"
        assert "WWW-Authenticate" not in headers
        status, _, body = request("GET", "/sign-in")
        assert status == 200 and b'HUD password' in body
        assert b'twelve-chars' not in body
        assert request("GET", "/api/summary")[0] == 401
        assert request("GET", "/assets/dashboard.js")[0] == 401
        assert request("GET", "/assets/black-marble-2016.jpg")[0] == 401
        assert not store.summary.called
        login_headers = {"Origin": f"http://{host}", "Content-Type": "application/json",
                         "X-Megalodon-Sign-In": "1"}
        assert request("POST", "/sign-in", b'{"password":"twelve-chars"}',
                       {**login_headers, "Origin": "http://attacker.invalid"})[0] == 403
        assert request("POST", "/sign-in", b'{"password":"wrong","password":"twelve-chars"}',
                       login_headers)[0] == 400
        assert request("POST", "/sign-in", b'{"password":"wrong"}', login_headers)[0] == 401
        assert request("GET", "/api/summary")[0] == 401
        status, headers, _ = request("POST", "/sign-in", b'{"password":"twelve-chars"}', login_headers)
        assert status == 200
        cookie = headers["Set-Cookie"].split(";", 1)[0]
        assert "HttpOnly" in headers["Set-Cookie"] and "SameSite=Strict" in headers["Set-Cookie"]
        assert request("GET", "/api/summary", headers={"Cookie": cookie})[0] == 200
        assert request("GET", "/api/summary", headers={"Cookie": cookie + "; " + cookie})[0] == 401
        for _ in range(5):
            assert request("POST", "/sign-in", b'{"password":"wrong"}', login_headers)[0] == 401
        assert request("POST", "/sign-in", b'{"password":"twelve-chars"}', login_headers)[0] == 429
        assert request("GET", "/api/summary", headers={"Cookie": cookie})[0] == 200
        assert store.summary.call_count == 2
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_a_bare_empty_query_is_no_query_on_the_public_routes():
    handler = type("EmptyQueryHandler", (dashboard.DashboardHandler,), {
        "store": Mock(), "http_read_password": "twelve-chars",
        "http_session_token": "private-session-token",
        "login_lock": dashboard.Lock(), "login_failures": 0, "login_blocked_until": 0.0,
    })
    server, thread = _serve(handler)
    host = f"127.0.0.1:{server.server_port}"

    def request(path):
        connection = HTTPConnection("127.0.0.1", server.server_port, timeout=2)
        try:
            connection.request("GET", path, headers={"Host": host})
            response = connection.getresponse()
            return response.status, dict(response.getheaders()), response.read()
        finally:
            connection.close()

    try:
        for path in ("/", "/?"):
            status, headers, _ = request(path)
            assert status == 303 and headers["Location"] == "/sign-in", path
        for path in ("/healthz", "/healthz?"):
            status, _, body = request(path)
            assert status == 200 and json.loads(body)["status"] == "ready", path
        for path in ("/sign-in", "/sign-in?"):
            status, _, body = request(path)
            assert status == 200 and b"HUD password" in body, path
        for path in ("/assets/sign-in.css?", "/assets/sign-in.js?"):
            assert request(path)[0] == 200, path
        # Only a bare "?" is no query; anything after it still is one.
        for path in ("/healthz??", "/healthz?x", "/sign-in?next=/"):
            assert request(path)[0] == 401, path
        assert not handler.store.summary.called
    finally:
        _stop(server, thread)


def test_default_hud_opens_without_sign_in_and_keeps_host_guard():
    store = Mock()
    store.summary.return_value = {"events": 1}
    handler = type("OpenLocalHandler", (dashboard.DashboardHandler,), {"store": store})
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        host = f"127.0.0.1:{server.server_port}"
        connection = HTTPConnection("127.0.0.1", server.server_port, timeout=2)
        connection.request("GET", "/", headers={"Host": host})
        response = connection.getresponse()
        assert response.status == 200
        assert b"MEGALODON" in response.read()
        connection.close()
        status, body, _ = _host_request(server, (host,))
        assert status == 200 and body == {"events": 1}
        status, _, _ = _host_request(server, ("attacker.invalid",))
        assert status == 400
        connection = HTTPConnection("127.0.0.1", server.server_port, timeout=2)
        connection.request("GET", "/sign-in", headers={"Host": host})
        response = connection.getresponse()
        assert response.status == 303 and response.getheader("Location") == "/"
        response.read()
        connection.close()
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_dashboard_rejects_untrusted_host_before_store_access():
    store = Mock()
    handler = type(
        "HostBoundDashboardHandler", (dashboard.DashboardHandler,), {"store": store}
    )
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_port
    try:
        invalid = (
            (),
            ("attacker.example",),
            (f"attacker.example:{port}",),
            ("localhost.",),
            ("127.00.0.1",),
            ("127.0.0.2",),
            (f"127.0.0.1:{port + 1}",),
            ("127.0.0.1", "attacker.example"),
        )
        for values in invalid:
            status, body, headers = _host_request(server, values)
            assert status == 400
            assert body == {"error": "invalid request host"}
            assert headers["Cache-Control"] == "no-store"
        store.summary.assert_not_called()
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_dashboard_accepts_only_bound_loopback_host_forms():
    store = Mock()
    store.summary.return_value = {
        "events": 0,
        "detections": 0,
        "actions": 0,
        "high_or_critical": 0,
    }
    handler = type(
        "ExpectedHostDashboardHandler", (dashboard.DashboardHandler,), {"store": store}
    )
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_port
    try:
        expected = (
            "127.0.0.1",
            f"127.0.0.1:{port}",
            "localhost",
            f"localhost:{port}",
        )
        for value in expected:
            status, body, _ = _host_request(server, (value,))
            assert status == 200
            assert body == store.summary.return_value
        assert store.summary.call_count == len(expected)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_dashboard_returns_a_fixed_503_when_a_served_read_fails():
    store = Mock()
    store.summary.side_effect = StorageSchemaError(
        "DASHBOARD_STORE:DIRECTORY_CHANGED:/private/operator/path"
    )
    store.recent.side_effect = StorageSchemaError(
        "DASHBOARD_STORE:READ_FAILED:/private/operator/path"
    )
    handler = type(
        "FailClosedDashboardHandler", (dashboard.DashboardHandler,), {"store": store}
    )
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        for path in ("/api/summary", "/api/events?limit=1"):
            status, body, headers = _host_request(
                server, (f"127.0.0.1:{server.server_port}",), path
            )
            assert status == 503
            assert body == {"error": "telemetry unavailable"}
            assert headers["Cache-Control"] == "no-store"
            assert "private" not in json.dumps(body)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def _serve(handler):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread


def _stop(server, thread):
    server.shutdown()
    server.server_close()
    thread.join(timeout=2)


def _raw_request(server, request: bytes, *, expect_refusal: bool = False) -> bytes:
    with socket.create_connection(("127.0.0.1", server.server_port), timeout=2) as connection:
        chunks = []
        try:
            connection.sendall(request)
            while chunk := connection.recv(65536):
                chunks.append(chunk)
        except (ConnectionResetError, ConnectionAbortedError):
            # Darwin and Windows may reset a connection closed before the request is read; Windows can also
            # report that as aborted.
            # A partial response or any unexpected reset must still fail.
            if sys.platform not in ("darwin", "win32") or not expect_refusal or chunks:
                raise
    return b"".join(chunks)


def test_basic_credentials_share_the_sign_in_throttle_before_verification():
    store = Mock()
    store.summary.return_value = {"events": 1}
    verifier = Mock()
    verifier.verify.side_effect = lambda supplied: supplied == b"correct horse battery"
    handler = type("ThrottledBasicHandler", (dashboard.DashboardHandler,), {
        "store": store, "http_read_password": None, "http_password_verifier": verifier,
        "http_session_token": "private-session-token",
        "login_lock": dashboard.Lock(), "login_failures": 0, "login_blocked_until": 0.0,
    })
    server, thread = _serve(handler)
    try:
        host = f"127.0.0.1:{server.server_port}"
        wrong = "Basic " + base64.b64encode(b"megalodon:wrong guess").decode("ascii")
        right = "Basic " + base64.b64encode(b"megalodon:correct horse battery").decode("ascii")
        # A request without credentials is not a failed guess.
        assert _host_request(server, (host,))[0] == 401
        for _ in range(5):
            assert _host_request(server, (host,), authorizations=(wrong,))[0] == 401
        assert verifier.verify.call_count == 5
        status, body, headers = _host_request(server, (host,), authorizations=(right,))
        assert status == 429 and headers["Retry-After"] == "30" and body == {"error": "try again shortly"}
        assert verifier.verify.call_count == 5, "a blocked guess never reaches the password verifier"
        assert not store.summary.called
        # The same block covers the sign-in page, so neither route can bypass the other.
        connection = HTTPConnection("127.0.0.1", server.server_port, timeout=2)
        connection.request("POST", "/sign-in", body=b'{"password":"correct horse battery"}', headers={
            "Host": host, "Origin": f"http://{host}", "Content-Type": "application/json", "X-Megalodon-Sign-In": "1"})
        assert connection.getresponse().status == 429
        connection.close()
        handler.login_blocked_until = 0.0
        assert _host_request(server, (host,), authorizations=(right,))[:2] == (200, {"events": 1})
        assert handler.login_failures == 0
    finally:
        _stop(server, thread)


def test_a_busy_refusal_waits_for_the_request_body_so_the_reply_is_not_lost():
    handler = type("BusyDashboardHandler", (dashboard.DashboardHandler,), {"maintenance_lock": dashboard.Lock()})
    server, thread = _serve(handler)
    handler.maintenance_lock.acquire()
    try:
        host = f"127.0.0.1:{server.server_port}"
        with socket.create_connection(("127.0.0.1", server.server_port), timeout=5) as connection:
            connection.sendall(f"POST /api/ai/ask HTTP/1.1\r\nHost: {host}\r\nContent-Length: 2\r\n\r\n".encode())
            # Replying and closing now would reset the connection when the body arrives.
            assert select.select([connection], [], [], 0.3)[0] == []
            connection.sendall(b"{}")
            assert b" 409 " in connection.recv(65536).split(b"\r\n")[0]
    finally:
        handler.maintenance_lock.release()
        _stop(server, thread)


def test_sign_in_is_not_refused_while_a_local_operation_holds_the_maintenance_lock():
    handler = type("BusySignInHandler", (dashboard.DashboardHandler,), {
        "store": Mock(), "http_read_password": "twelve-chars", "http_session_token": "private-session-token",
        "login_lock": dashboard.Lock(), "login_failures": 0, "login_blocked_until": 0.0,
        "maintenance_lock": dashboard.Lock(),
    })
    server, thread = _serve(handler)
    # A long local POST (for example a model request) owns the shared lock.
    handler.maintenance_lock.acquire()
    try:
        host = f"127.0.0.1:{server.server_port}"
        headers = {"Host": host, "Origin": f"http://{host}", "Content-Type": "application/json",
                   "X-Megalodon-Sign-In": "1"}
        connection = HTTPConnection("127.0.0.1", server.server_port, timeout=2)
        connection.request("POST", "/sign-in", body=b'{"password":"twelve-chars"}', headers=headers)
        response = connection.getresponse()
        assert response.status == 200, "a correct password is not shown as wrong while the HUD is busy"
        assert "megalodon_session_" in response.getheader("Set-Cookie")
        connection.close()
        # Other state-changing routes still wait for the running operation.
        connection = HTTPConnection("127.0.0.1", server.server_port, timeout=2)
        connection.request("POST", "/api/ai/ask", body=b"{}", headers={
            "Host": host, "Origin": f"http://{host}", "Content-Type": "application/json",
            "Cookie": f"megalodon_session_{server.server_port}=private-session-token"})
        assert connection.getresponse().status == 409
        connection.close()
    finally:
        handler.maintenance_lock.release()
        _stop(server, thread)


@pytest.mark.parametrize("first_route", ("basic", "form"))
def test_concurrent_password_checks_share_one_slot_and_preserve_lockout(first_route):
    entered, release = Event(), Event()
    store = Mock()
    store.summary.return_value = {"events": 1}
    verifier = Mock()

    def verify(supplied):
        if not entered.is_set():
            entered.set()
            assert release.wait(timeout=5), "test did not release the first verifier"
        return supplied == b"correct horse battery"

    verifier.verify.side_effect = verify
    handler = type("ConcurrentLoginHandler", (dashboard.DashboardHandler,), {
        "store": store, "http_read_password": None, "http_password_verifier": verifier,
        "http_session_token": "private-session-token",
        "login_lock": dashboard.Lock(), "login_failures": 0, "login_blocked_until": 0.0,
    })
    server, thread = _serve(handler)
    host = f"127.0.0.1:{server.server_port}"

    def request(route, password="wrong guess"):
        if route == "basic":
            auth = "Basic " + base64.b64encode(f"megalodon:{password}".encode()).decode("ascii")
            return _host_request(server, (host,), authorizations=(auth,))
        connection = HTTPConnection("127.0.0.1", server.server_port, timeout=2)
        try:
            connection.request("POST", "/sign-in", body=json.dumps({"password": password}), headers={
                "Host": host, "Origin": f"http://{host}", "Content-Type": "application/json",
                "X-Megalodon-Sign-In": "1",
            })
            response = connection.getresponse()
            return response.status, json.loads(response.read()), dict(response.getheaders())
        finally:
            connection.close()

    try:
        with ThreadPoolExecutor(max_workers=5) as pool:
            first = pool.submit(request, first_route)
            try:
                assert entered.wait(timeout=2)
                # No credentials still returns 401 without joining the verifier queue.
                assert _host_request(server, (host,))[0] == 401
                concurrent = [pool.submit(request, route)
                              for route in ("basic", "form", "basic", "form")]
                for _route, result in zip(("basic", "form", "basic", "form"), concurrent, strict=True):
                    status, body, headers = result.result(timeout=2)
                    # The form route skips the POST maintenance lock, so both
                    # routes reach the shared password slot and get 429.
                    assert (status, body) == (429, {"error": "try again shortly"})
                    assert headers["Retry-After"] == "30"
                assert verifier.verify.call_count == 1
                assert not store.summary.called
            finally:
                release.set()
            assert first.result(timeout=2)[0] == 401
        assert handler.login_failures == 1, "busy requests must not count as failures"
        for route in ("basic", "form", "basic", "form"):
            assert request(route)[0] == 401
        assert verifier.verify.call_count == 5
        for route in ("basic", "form"):
            assert request(route, "correct horse battery")[0] == 429
        assert verifier.verify.call_count == 5
        handler.login_blocked_until = 0.0
        assert request("basic", "correct horse battery")[:2] == (200, {"events": 1})
        assert handler.login_failures == 0
        assert request("form", "correct horse battery")[:2] == (200, {"status": "signed_in"})
    finally:
        release.set()
        _stop(server, thread)


def test_a_refused_sign_in_reads_its_password_before_it_answers():
    """Closing a connection with bytes unread resets it: on Windows the browser then lost the "try again shortly"."""
    handler = type("RefusedLoginHandler", (dashboard.DashboardHandler,), {
        "store": Mock(), "http_read_password": None, "http_password_verifier": Mock(),
        "http_session_token": "private-session-token",
        "login_lock": dashboard.Lock(), "login_failures": 5, "login_blocked_until": float("inf"),
    })
    server, thread = _serve(handler)
    body = b'{"password":"wrong guess"}'
    try:
        with socket.create_connection(("127.0.0.1", server.server_port), timeout=5) as client:
            client.sendall((f"POST /sign-in HTTP/1.1\r\nHost: 127.0.0.1:{server.server_port}\r\n"
                            f"Origin: http://127.0.0.1:{server.server_port}\r\nContent-Type: application/json\r\n"
                            f"X-Megalodon-Sign-In: 1\r\nContent-Length: {len(body)}\r\n\r\n").encode())
            client.settimeout(0.3)
            with pytest.raises(TimeoutError):
                client.recv(1)                     # no answer while the password is still on its way
            client.settimeout(5)
            client.sendall(body)
            assert b" 429 " in client.recv(4096).split(b"\r\n")[0]
        assert not handler.http_password_verifier.verify.called
    finally:
        _stop(server, thread)


@pytest.mark.parametrize("refusal", ("busy", "blocked"))
def test_sign_in_rechecks_admission_after_body_read(refusal):
    prechecked, entered, release = Event(), Event(), Event()
    verifier = Mock()

    def verify(_supplied):
        entered.set()
        assert release.wait(timeout=5)
        return False

    def preflight(self):
        blocked = dashboard.DashboardHandler._login_blocked(self)
        if not blocked:
            prechecked.set()
        return blocked

    verifier.verify.side_effect = verify
    handler = type("BodyReadLoginHandler", (dashboard.DashboardHandler,), {
        "store": Mock(), "http_read_password": None, "http_password_verifier": verifier,
        "http_session_token": "private-session-token", "_login_blocked": preflight,
        "login_lock": dashboard.Lock(), "login_failures": 4, "login_blocked_until": 0.0,
    })
    server, thread = _serve(handler)
    host = f"127.0.0.1:{server.server_port}"
    connection = HTTPConnection("127.0.0.1", server.server_port, timeout=2)
    body = b'{"password":"correct horse battery"}'
    try:
        # Let the form pass its preflight, then pause its real socket at the body read.
        connection.putrequest("POST", "/sign-in")
        for name, value in {"Origin": f"http://{host}", "Content-Type": "application/json",
                            "Content-Length": str(len(body)), "X-Megalodon-Sign-In": "1"}.items():
            connection.putheader(name, value)
        connection.endheaders()
        assert prechecked.wait(timeout=2)
        wrong = "Basic " + base64.b64encode(b"megalodon:wrong guess").decode("ascii")
        with ThreadPoolExecutor(max_workers=1) as pool:
            first = pool.submit(_host_request, server, (host,), authorizations=(wrong,))
            try:
                assert entered.wait(timeout=2)
                if refusal == "blocked":
                    release.set()
                    assert first.result(timeout=2)[0] == 401
                connection.send(body)
                response = connection.getresponse()
                assert response.status == 429
                assert json.loads(response.read()) == {"error": "try again shortly"}
                assert response.getheader("Retry-After") == "30"
                assert verifier.verify.call_count == 1
                assert not handler.store.summary.called
            finally:
                release.set()
            assert first.result(timeout=2)[0] == 401
        assert handler.login_blocked_until > 0
    finally:
        release.set()
        connection.close()
        _stop(server, thread)


@pytest.mark.parametrize("failure", (RuntimeError("verifier failed"), KeyboardInterrupt()))
def test_verifier_exception_releases_admission_and_counts_failure(failure):
    handler_class = type("FailedVerifierHandler", (dashboard.DashboardHandler,), {
        "login_lock": dashboard.Lock(), "login_failures": 0, "login_blocked_until": 0.0,
    })
    handler = object.__new__(handler_class)
    with pytest.raises(type(failure)):
        handler._check_login(Mock(side_effect=failure))
    assert handler_class.login_failures == 1
    assert handler._check_login(lambda: True) is True
    assert handler_class.login_failures == 0


@pytest.mark.parametrize("header", [
    b"Cookie: megalodon_session_{port}=\xe9\xe9",
    b"X-Megalodon-AI-Token: \xe9\xe9",
])
def test_non_ascii_secret_headers_are_refused_not_crashed(header):
    store = Mock()
    store.summary.return_value = {"events": 1}
    handler = type("NonAsciiHandler", (dashboard.DashboardHandler,), {
        "store": store, "http_read_password": "twelve-chars", "http_session_token": "private-session-token",
        "ai_operator_token": "private-ai-token",
        "login_lock": dashboard.Lock(), "login_failures": 0, "login_blocked_until": 0.0,
    })
    server, thread = _serve(handler)
    try:
        port = server.server_port
        path = b"/api/summary" if header.startswith(b"Cookie") else b"/api/ai/status"
        extra = b"" if header.startswith(b"Cookie") else b"X-Megalodon-AI-Check: 1\r\n"
        if not header.startswith(b"Cookie"):
            # Reach the AI token comparison: sign in first with the valid session cookie.
            extra += b"Cookie: megalodon_session_%d=private-session-token\r\n" % port
        handler.ai_settings = dashboard.AISettings(enabled=True)
        response = _raw_request(server, b"GET " + path + b" HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n" % port
                                + header.replace(b"{port}", str(port).encode()) + b"\r\n" + extra
                                + b"Connection: close\r\n\r\n")
        status = response.split(b"\r\n", 1)[0]
        assert status in (b"HTTP/1.0 401 Unauthorized", b"HTTP/1.0 403 Forbidden"), response[:200]
        assert not store.summary.called
    finally:
        _stop(server, thread)


def test_stdlib_refusals_keep_security_headers_and_hide_versions():
    handler = type("RefusalHandler", (dashboard.DashboardHandler,), {"store": Mock()})
    server, thread = _serve(handler)
    try:
        port = server.server_port
        host = b"Host: 127.0.0.1:%d\r\n" % port
        for method, has_body in ((b"OPTIONS", True), (b"PUT", True), (b"HEAD", False)):
            response = _raw_request(server, method + b" / HTTP/1.1\r\n" + host + b"\r\n")
            head, _, body = response.partition(b"\r\n\r\n")
            lines = head.split(b"\r\n")
            assert lines[0].startswith(b"HTTP/1.0 501"), lines[0]
            headers = {k.lower(): v for k, _, v in (line.partition(b": ") for line in lines[1:])}
            assert b"frame-ancestors 'none'" in headers[b"content-security-policy"]
            assert headers[b"x-content-type-options"] == b"nosniff"
            assert headers[b"cache-control"] == b"no-store"
            assert headers[b"content-type"] == b"application/json; charset=utf-8"
            assert headers[b"server"] == b"MEGALODON", "no Python or BaseHTTP version banner"
            assert (json.loads(body) == {"error": "request refused"}) if has_body else body == b""
        response = _raw_request(server, b"GET /" + b"x" * 70000 + b" HTTP/1.1\r\n\r\n")
        assert response.startswith(b"HTTP/1.0 414"), response[:80]
        assert b"Python" not in response and b"<html" not in response.lower()
    finally:
        _stop(server, thread)


_TCP_HEADER = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"


def _tcp_row(local, remote, uid):
    return f"   0: {local} {remote} 01 00000000:00000000 00:00000000 00000000 {uid:>5}        0 1 1 0000000000000000 20 4 30 10 -1\n"


def test_loopback_peer_uid_reads_only_the_exact_client_row(tmp_path, monkeypatch):
    client, server = ("127.0.0.1", 40000), ("127.0.0.1", 8787)
    local, remote = dashboard._proc_tcp_address(client), dashboard._proc_tcp_address(server)
    table = tmp_path / "tcp"
    table.write_text(_TCP_HEADER
                     + _tcp_row(remote, local, 0)                                   # the server's accepted socket
                     + _tcp_row(local, dashboard._proc_tcp_address(("127.0.0.1", 9)), 7)  # same client port, other peer
                     + _tcp_row(local, remote, 1234), encoding="ascii")
    assert dashboard.loopback_peer_uid(client, server, table=str(table)) == 1234
    # No row, an unreadable table, a malformed uid or address, and an oversized table all prove nothing.
    assert dashboard.loopback_peer_uid(("127.0.0.1", 40001), server, table=str(table)) is None
    assert dashboard.loopback_peer_uid(client, server, table=str(tmp_path / "missing")) is None
    (tmp_path / "bad").write_text(_TCP_HEADER + _tcp_row(local, remote, "12x"), encoding="ascii")
    assert dashboard.loopback_peer_uid(client, server, table=str(tmp_path / "bad")) is None
    for address in (("not-an-ip", 1), ("127.0.0.1", 70000), ("127.0.0.1", "1"), ()):
        assert dashboard.loopback_peer_uid(address, server, table=str(table)) is None
    monkeypatch.setattr(dashboard, "_PROC_NET_TCP_MAX_BYTES", len(_TCP_HEADER) + 10)
    assert dashboard.loopback_peer_uid(client, server, table=str(table)) is None


@pytest.mark.parametrize("mapped", (False, pytest.param(True, marks=pytest.mark.skipif(
    not sys.platform.startswith("linux"), reason="Linux mapped-client admission"))))
def test_server_refuses_another_accounts_connection_before_reading(monkeypatch, mapped):
    store = Mock()
    store.summary.return_value = {"events": 1}
    seen = []

    def peer_uid(client_address, server_address):
        seen.append((client_address, server_address))
        return owner

    account = os.geteuid() if hasattr(os, "geteuid") else 1000
    monkeypatch.setattr(os, "geteuid", lambda: account, raising=False)     # Windows has none
    monkeypatch.setattr(dashboard, "loopback_peer_uid", peer_uid)
    handler = type("PeerHandler", (dashboard.DashboardHandler,), {"store": store})
    server = dashboard.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    server.require_same_account_peer = True
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        host = f"127.0.0.1:{server.server_port}"
        def request(server, data):
            if mapped:
                return _mapped_raw_request(server, data)
            return _raw_request(server, data, expect_refusal=True)

        owner = account + 1
        response = request(server, b"GET /api/summary HTTP/1.1\r\nHost: " + host.encode() + b"\r\n\r\n")
        assert response == b"", "another account's connection is closed without a response"
        assert not store.summary.called
        assert seen and seen[-1][1] == ("127.0.0.1", server.server_port)
        owner = None
        assert request(server, b"GET /api/summary HTTP/1.1\r\nHost: " + host.encode() + b"\r\n\r\n") == b""
        assert not store.summary.called
        owner = account
        assert _host_request(server, (host,))[:2] == (200, {"events": 1})
    finally:
        _stop(server, thread)


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux exposes socket owners in /proc/net/tcp")
def test_real_proc_table_admits_this_accounts_own_connection():
    store = Mock()
    store.summary.return_value = {"events": 1}
    server = dashboard.ThreadingHTTPServer(("127.0.0.1", 0), type("OwnPeerHandler", (dashboard.DashboardHandler,), {"store": store}))
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        assert server.require_same_account_peer is True
        assert _host_request(server, (f"127.0.0.1:{server.server_port}",))[:2] == (200, {"events": 1})
    finally:
        _stop(server, thread)


def test_platforms_without_owner_proof_keep_the_same_host_boundary(monkeypatch):
    monkeypatch.setattr(dashboard, "loopback_peer_uid", lambda *_: None)
    store = Mock()
    store.summary.return_value = {"events": 1}
    server = dashboard.ThreadingHTTPServer(("127.0.0.1", 0), type("PortableHandler", (dashboard.DashboardHandler,), {"store": store}))
    server.require_same_account_peer = False
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        assert _host_request(server, (f"127.0.0.1:{server.server_port}",))[0] == 200
    finally:
        _stop(server, thread)


def _mapped_tcp_address(address):
    # Linux prints each native-endian 32-bit word of an IPv6 address separately.
    raw = bytes(10) + b"\xff\xff" + socket.inet_aton(address[0])
    return "".join(f"{int.from_bytes(raw[i:i + 4], sys.byteorder):08X}"
                   for i in range(0, 16, 4)) + f":{address[1]:04X}"


def _mapped_raw_request(server, request):
    try:
        connection = socket.socket(socket.AF_INET6)
    except OSError as error:
        if error.errno == errno.EAFNOSUPPORT:
            pytest.skip("IPv6 sockets are unavailable")
        raise
    with connection:
        connection.settimeout(2)
        try:
            connection.connect(("::ffff:127.0.0.1", server.server_port))
        except OSError as error:
            if error.errno in (errno.EAFNOSUPPORT, errno.ENETUNREACH, errno.EADDRNOTAVAIL):
                pytest.skip("IPv4-mapped IPv6 loopback is unavailable")
            raise
        connection.sendall(request)
        chunks = []
        while chunk := connection.recv(4096):
            chunks.append(chunk)
    return b"".join(chunks)


def test_loopback_peer_uid_reads_only_the_exact_mapped_client_row(tmp_path):
    client, server = ("127.0.0.1", 40000), ("127.0.0.1", 8787)
    local, remote = _mapped_tcp_address(client), _mapped_tcp_address(server)
    table, table6 = tmp_path / "tcp", tmp_path / "tcp6"
    table.write_text(_TCP_HEADER, encoding="ascii")
    table6.write_text(_TCP_HEADER
                      + _tcp_row(remote, local, 0)
                      + _tcp_row(local, _mapped_tcp_address(("127.0.0.1", 9)), 7)
                      + _tcp_row("00000000000000000000000001000000:9C40", remote, 8)
                      + _tcp_row(local, remote, 1234), encoding="ascii")
    assert dashboard.loopback_peer_uid(client, server, table=str(table), table6=str(table6)) == 1234
    assert dashboard.loopback_peer_uid(("127.0.0.1", 40001), server,
                                       table=str(table), table6=str(table6)) is None


@pytest.mark.parametrize("failure", ("missing", "bad_uid", "bad_ascii", "oversized",
                                    "combined_budget", "tcp_failure", "tcp_bad_uid"))
def test_mapped_peer_lookup_fails_closed(tmp_path, monkeypatch, failure):
    client, server = ("127.0.0.1", 40000), ("127.0.0.1", 8787)
    table, table6 = tmp_path / "tcp", tmp_path / "tcp6"
    table.write_text(_TCP_HEADER, encoding="ascii")
    mapped_row = _tcp_row(_mapped_tcp_address(client), _mapped_tcp_address(server), 1234)
    table6.write_text(_TCP_HEADER + mapped_row, encoding="ascii")
    if failure == "missing":
        table6.unlink()
    elif failure == "bad_uid":
        table6.write_text(_TCP_HEADER + _tcp_row(_mapped_tcp_address(client),
                          _mapped_tcp_address(server), "12x"), encoding="ascii")
    elif failure == "bad_ascii":
        table6.write_bytes(_TCP_HEADER.encode("ascii") + b"\xff\n" + mapped_row.encode("ascii"))
    elif failure == "oversized":
        monkeypatch.setattr(dashboard, "_PROC_NET_TCP_MAX_BYTES", len(_TCP_HEADER) + 10)
    elif failure == "combined_budget":
        # Each table alone fits, but scanning both exceeds the shared budget.
        monkeypatch.setattr(dashboard, "_PROC_NET_TCP_MAX_BYTES", len(_TCP_HEADER) + len(mapped_row))
    elif failure == "tcp_failure":
        table.unlink()
    else:
        # A failed IPv4 proof cannot fall through to an apparently valid mapped row.
        table.write_text(_TCP_HEADER + _tcp_row(dashboard._proc_tcp_address(client),
                         dashboard._proc_tcp_address(server), "12x"), encoding="ascii")
    assert dashboard.loopback_peer_uid(client, server, table=str(table), table6=str(table6)) is None


def test_ipv4_owner_lookup_does_not_require_the_optional_tcp6_table(tmp_path):
    client, server = ("127.0.0.1", 40000), ("127.0.0.1", 8787)
    table = tmp_path / "tcp"
    table.write_text(_TCP_HEADER + _tcp_row(dashboard._proc_tcp_address(client),
                     dashboard._proc_tcp_address(server), 1234), encoding="ascii")
    assert dashboard.loopback_peer_uid(client, server, table=str(table),
                                       table6=str(tmp_path / "missing")) == 1234


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux exposes socket owners in procfs")
def test_real_proc_table_admits_this_accounts_mapped_connection():
    # An IPv6 client can connect to the existing IPv4 listener through a mapped
    # address. Its client row lives in tcp6 even though accept() returns IPv4.
    with socket.socket(socket.AF_INET) as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(2)
        try:
            client = socket.socket(socket.AF_INET6)
        except OSError as error:
            if error.errno == errno.EAFNOSUPPORT:
                pytest.skip("IPv6 sockets are unavailable")
            raise
        with client:
            client.settimeout(2)
            try:
                client.connect(("::ffff:127.0.0.1", listener.getsockname()[1]))
            except OSError as error:
                if error.errno in (errno.EAFNOSUPPORT, errno.ENETUNREACH, errno.EADDRNOTAVAIL):
                    pytest.skip("IPv4-mapped IPv6 loopback is unavailable")
                raise
            accepted, address = listener.accept()
            with accepted:
                assert dashboard.loopback_peer_uid(address, listener.getsockname()) == os.geteuid()
        handler = type("MappedPeerHandler", (dashboard.DashboardHandler,), {"store": Mock()})
        handler.store.summary.return_value = {"events": 1}
        server = dashboard.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            response = _mapped_raw_request(server,
                f"GET /api/summary HTTP/1.1\r\nHost: 127.0.0.1:{server.server_port}\r\n\r\n".encode("ascii"))
            head, _, body = response.partition(b"\r\n\r\n")
            assert head.startswith(b"HTTP/1.0 200")
            assert json.loads(body) == {"events": 1}
        finally:
            _stop(server, thread)


def test_http09_simple_request_gets_fixed_refusal_with_security_headers():
    handler = type("SimpleRequestHandler", (dashboard.DashboardHandler,), {"store": Mock()})
    server, thread = _serve(handler)
    try:
        # A genuine simple-request client sends no header block and waits; the
        # refusal must not depend on one arriving (3.11/3.12 would wait for it).
        for request in (b"GET /\r\n", b"GET /\r\n\r\n", b"POST /api/storage\r\n"):
            response = _raw_request(server, request)
            head, _, body = response.partition(b"\r\n\r\n")
            lines = head.split(b"\r\n")
            assert lines[0].startswith(b"HTTP/1.0 400"), (request, response[:80])
            headers = {k.lower(): v for k, _, v in (line.partition(b": ") for line in lines[1:])}
            assert headers[b"x-content-type-options"] == b"nosniff"
            assert headers[b"server"] == b"MEGALODON"
            assert json.loads(body) == {"error": "request refused"}
        assert not handler.store.summary.called
    finally:
        _stop(server, thread)


@pytest.mark.parametrize("line", (b"GET / HTTP/1.0 extra", b"GET / FOO", b"GET / HTTP/1", b"GET / HTTP/x.y",
                                  b"GET / HTTP/2.0", b"GET"))
def test_malformed_request_line_gets_a_status_line_and_security_headers(line):
    handler = type("MalformedLineHandler", (dashboard.DashboardHandler,), {"store": Mock()})
    server, thread = _serve(handler)
    try:
        # 3.11/3.12 refuse these before leaving HTTP/0.9, which writes no status
        # line or headers; the refusal must be the same on every release.
        response = _raw_request(server, line + b"\r\nHost: 127.0.0.1:%d\r\n\r\n" % server.server_port)
        head, _, body = response.partition(b"\r\n\r\n")
        lines = head.split(b"\r\n")
        assert re.fullmatch(rb"HTTP/1\.0 (400|505) .*", lines[0]), response[:80]
        headers = {k.lower(): v for k, _, v in (row.partition(b": ") for row in lines[1:])}
        assert headers[b"x-content-type-options"] == b"nosniff"
        assert headers[b"cache-control"] == b"no-store"
        assert headers[b"server"] == b"MEGALODON"
        assert json.loads(body) == {"error": "request refused"}
        assert not handler.store.summary.called
    finally:
        _stop(server, thread)


def test_authenticated_storage_post_checks_the_password_once(monkeypatch):
    monkeypatch.setattr(dashboard, "_tool_management_user", lambda: True)
    verifier = Mock()
    verifier.verify.side_effect = lambda supplied: supplied == b"synthetic private phrase 123"
    token = "t" * 32
    evidence = SimpleNamespace(token=token, enabled=False, preview=lambda policy: {"ok": "preview"})
    handler = type("StorageHandler", (dashboard.DashboardHandler,), {
        "store": Mock(), "http_password_verifier": verifier, "http_session_token": "s" * 43,
        "evidence": evidence, "login_lock": dashboard.Lock(), "login_failures": 0,
        "login_blocked_until": 0.0,
    })
    server, thread = _serve(handler)
    try:
        port = server.server_port
        auth = base64.b64encode(b"megalodon:synthetic private phrase 123")
        body = b'{"action":"preview","policy":{}}'
        response = _raw_request(server, (
            b"POST /api/storage HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nOrigin: http://127.0.0.1:%d\r\n"
            b"Authorization: Basic %s\r\nX-Megalodon-Storage-Token: %s\r\n"
            b"Content-Type: application/json\r\nContent-Length: %d\r\n\r\n"
        ) % (port, port, auth, token.encode(), len(body)) + body)
        assert response.startswith(b"HTTP/1.0 200"), response[:80]
        assert verifier.verify.call_count == 1
    finally:
        _stop(server, thread)


def test_session_cookie_is_found_beside_other_local_apps_cookies():
    store = Mock()
    store.summary.return_value = {"events": 1}
    handler = type("SharedCookieHandler", (dashboard.DashboardHandler,), {
        "store": store, "http_read_password": "twelve-chars",
        "http_session_token": "private-session-token",
        "login_lock": dashboard.Lock(), "login_failures": 0, "login_blocked_until": 0.0,
    })
    server, thread = _serve(handler)
    try:
        port = server.server_port
        # Browsers send every 127.0.0.1 cookie regardless of port, such as a
        # notebook server's XSRF and login cookies.
        neighbours = (b'_xsrf=2|' + b"a" * 120 + b'; username-localhost-8888="2|1:0|'
                      + b"b" * 400 + b'"')
        ours = b"megalodon_session_%d=private-session-token" % port

        def summary(cookie: bytes) -> bytes:
            return _raw_request(server, b"GET /api/summary HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n"
                                b"Cookie: %s\r\n\r\n" % (port, cookie))

        assert summary(neighbours + b"; " + ours).startswith(b"HTTP/1.0 200")
        oversized = b"x=" + b"y" * dashboard.MAX_COOKIE_HEADER_BYTES + b"; " + ours
        assert summary(oversized).startswith(b"HTTP/1.0 401")
        assert store.summary.call_count == 1
    finally:
        _stop(server, thread)
