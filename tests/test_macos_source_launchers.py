"""Safe Mac launcher contract; no real setup or dashboard is executed here."""
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from tools import macos_evaluation_open as opener

ROOT = Path(__file__).resolve().parents[1]


def test_smoke_reads_the_whole_mac_page_and_refuses_short_or_unbounded_responses(monkeypatch):
    pytest.importorskip("pty")
    from tools import macos_evaluation_smoke as smoke
    body = b"MEGALODON" + bytes(286365)
    response = Mock(status=200)
    response.getheader.return_value = str(len(body))
    response.read.side_effect = lambda size: body[:size]
    connection = Mock()
    connection.getresponse.return_value = response
    monkeypatch.setattr(smoke, "HTTPConnection", Mock(return_value=connection))
    assert smoke.request("/") == (200, body)
    for length in (None, "0", "-1", "invalid", "9999999999", str(len(body) + 1)):
        response.getheader.return_value = length
        with pytest.raises(RuntimeError, match="MACOS_LAUNCHER:RESPONSE"):
            smoke.request("/")
    response.getheader.return_value = str(len(body))
    with pytest.raises(RuntimeError, match="MACOS_LAUNCHER:RESPONSE"):
        smoke.request("/api/summary")
    assert connection.close.call_count == 8


def test_smoke_consumes_terminal_output_while_waiting_for_exit(capsys):
    pytest.importorskip("pty")
    from tools import macos_evaluation_smoke as smoke
    import os
    master, slave = smoke.pty.openpty()
    try:
        with subprocess.Popen([sys.executable, "-I", "-c", "import sys;sys.stdout.write('x'*60000)"],
                              stdout=slave, stderr=slave) as child:
            os.close(slave)
            slave = -1
            try:
                smoke.wait_for_stop(master, child, timeout=5)
                assert child.returncode == 0
            finally:
                if child.poll() is None:
                    child.kill()
        assert capsys.readouterr() == ("", "")
    finally:
        os.close(master)
        if slave != -1:
            os.close(slave)


def test_setup_help_is_inert_and_discloses_check():
    result = subprocess.run(["bash", str(ROOT / "Start-MEGALODON-Evaluation.command"), "--help"],
                            capture_output=True, text=True, check=True, timeout=5)
    assert "CPython 3.15, 3.14, 3.13, 3.12 or 3.11" in result.stdout and "--check" in result.stdout


def test_source_open_uses_fixed_synthetic_and_read_only_routes():
    sample, view = opener.commands("/private/reviewed path/.venv/bin/python")
    assert sample[1:] == ["-I", "-m", "megalodon", "run", "--source", "sample", "--max-events", "14"]
    assert view[1:] == ["-I", "-m", "megalodon", "dashboard", "--host", "127.0.0.1", "--port",
                       "8797", "--require-sign-in", "--no-auto-companions"]


@pytest.mark.parametrize("value", [None, {}, {"source": "sample", "status": "completed",
                             "termination_reason": "source_exhausted", "processed": True}])
def test_bad_receipt_refused(value):
    assert not opener._valid_sample(value)


def test_only_exact_sample_receipt_accepted():
    assert opener._valid_sample({"source": "sample", "status": "completed",
                                 "termination_reason": "source_exhausted", "processed": 13})


def test_cancel_before_writes_or_commands(tmp_path, monkeypatch):
    monkeypatch.setattr(opener, "_require_environment", Mock())
    monkeypatch.setattr(opener.sys, "stdin", SimpleNamespace(isatty=lambda: True))
    monkeypatch.setattr(opener.sys, "stdout", SimpleNamespace(isatty=lambda: True, write=lambda _: None, flush=lambda: None))
    monkeypatch.setattr("builtins.input", lambda _: "")
    monkeypatch.setattr(opener.subprocess, "run", Mock(side_effect=AssertionError("unexpected child")))
    assert opener.run(tmp_path) == 0
    assert not list(tmp_path.iterdir())
    opener.subprocess.run.assert_not_called()


def test_failed_sample_never_starts_dashboard_and_removes_only_disposable_path(tmp_path, monkeypatch):
    monkeypatch.setattr(opener, "_require_environment", Mock())
    monkeypatch.setattr(opener.sys, "stdin", SimpleNamespace(isatty=lambda: True))
    monkeypatch.setattr(opener.sys, "stdout", SimpleNamespace(isatty=lambda: True, write=lambda _: None, flush=lambda: None))
    monkeypatch.setattr("builtins.input", lambda _: opener.CONFIRM)
    sentinel = tmp_path / "retained"
    sentinel.write_bytes(b"existing")
    called = Mock(return_value=SimpleNamespace(stdout=b"{}", returncode=0))
    monkeypatch.setattr(opener.subprocess, "run", called)
    with pytest.raises(ValueError):
        opener.run(tmp_path)
    assert called.call_count == 1
    assert list(tmp_path.iterdir()) == [sentinel] and sentinel.read_bytes() == b"existing"


def test_darwin_reader_uses_existing_verified_connect_and_keeps_read_only_parameters(tmp_path, monkeypatch):
    import sqlite3
    from megalodon import storage

    reader = storage.DashboardStore.__new__(storage.DashboardStore)
    reader.path = tmp_path / "audit.db"
    reader._sqlite_path = Path("/dev/fd/42")
    reader._database_descriptor = 42
    reader._directory_descriptor = 43
    reader._assert_path_identity = Mock()
    reader._assert_directory_generation = Mock()
    connection = sqlite3.connect(":memory:")
    try:
        connect = Mock(return_value=connection)
        verify = Mock()
        monkeypatch.setattr(storage.sys, "platform", "darwin")
        monkeypatch.setattr(storage, "_connect_verified_sqlite", connect)
        monkeypatch.setattr(storage, "_validate_connection_path", verify)
        monkeypatch.setattr(storage, "_directory_generation", lambda fd: ("generation", fd))
        for query in ("mode=ro&immutable=1&cache=private", "mode=ro&cache=private"):
            assert reader._connect(query) is connection
            assert connect.call_args.args == (
                reader.path.as_uri() + "?" + query, reader.path, 42, 43, "DASHBOARD_STORE"
            )
            assert connect.call_args.kwargs["check_same_thread"] is False
            verify.assert_called_with(connection, reader.path, "DASHBOARD_STORE", anchor=None)
            reader._assert_directory_generation.assert_called_with(("generation", 43))
        assert reader._assert_path_identity.call_count == 4
    finally:
        connection.close()


def test_mac_numeric_loopback_bind_never_uses_reverse_dns(monkeypatch):
    import socket
    from megalodon import dashboard

    monkeypatch.setattr(dashboard.sys, "platform", "darwin")
    resolve = Mock(side_effect=AssertionError("numeric Mac loopback needs no reverse lookup"))
    monkeypatch.setattr(socket, "getfqdn", resolve)
    with dashboard.ThreadingHTTPServer(("127.0.0.1", 0), dashboard.DashboardHandler) as server:
        assert server.server_name == "127.0.0.1"
        assert server.server_port == server.server_address[1]
    resolve.assert_not_called()


@pytest.mark.skipif(sys.platform == "win32", reason="Mac instructions require a POSIX shell")
def test_mac_paste_blocks_require_a_fresh_checkout(tmp_path):
    import shutil

    blocks = []
    for relative in ("INSTALL.md", "docs/updating.md"):
        section = (ROOT / relative).read_text(encoding="utf-8").split("# macOS core evaluation", 1)[1]
        blocks.append(section.split("```bash\n", 1)[1].split("```", 1)[0])
    assert blocks[0] == blocks[1] and "#" not in blocks[0]
    for shell in ("bash", "zsh"):
        program = shutil.which(shell)
        if not program:
            continue
        source = tmp_path / (shell + " checkout")
        source.mkdir()
        env = {"HOME": str(tmp_path), "PATH": "/usr/bin:/bin"}

        def paste(folder):
            return subprocess.run([program, "-fc", blocks[0]], cwd=folder, env=env,
                                  capture_output=True, timeout=5, check=False)

        assert paste(tmp_path).returncode != 0
        assert paste(source).returncode != 0
        (source / "pyproject.toml").touch()
        (source / "tools").mkdir()
        (source / "tools/source_evaluation_setup.py").touch()
        (source / "Start-MEGALODON-Evaluation.command").write_text("echo guided\n", encoding="utf-8")
        assert paste(source).stdout == b"guided\n"
        target = source / ".venv"
        target.mkdir()
        assert paste(source).returncode != 0
        target.rmdir()
        target.symlink_to("missing")
        assert paste(source).returncode != 0


def test_launcher_probe_matches_dashboard_address_reuse(monkeypatch):
    pytest.importorskip("pty")
    import socket
    from unittest.mock import MagicMock, call
    from tools import macos_evaluation_smoke as smoke

    probe = MagicMock()
    factory = MagicMock()
    factory.return_value.__enter__.return_value = probe
    monkeypatch.setattr(smoke.socket, "socket", factory)
    smoke.check_launcher_port()
    assert probe.method_calls == [
        call.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1),
        call.bind(("127.0.0.1", 8797)),
    ]


def test_launcher_probe_refuses_active_loopback_listener(monkeypatch):
    pytest.importorskip("pty")
    import errno
    import socket
    from tools import macos_evaluation_smoke as smoke

    with socket.socket() as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        monkeypatch.setattr(smoke, "PORT", listener.getsockname()[1])
        with pytest.raises(OSError) as error:
            smoke.check_launcher_port()
        assert error.value.errno == errno.EADDRINUSE
        listener.setblocking(False)
        with pytest.raises(BlockingIOError):
            listener.accept()


def test_only_one_explicit_unprivileged_decimal_port_is_accepted():
    assert opener.requested_port([]) is None
    for port in (1024, 8798, 65535):
        assert opener.requested_port(["--port", str(port)]) == port
    for value in ("", "0", "1023", "65536", "08798", "+8798", "8798 ", "８７９８"):
        with pytest.raises(ValueError):
            opener.requested_port(["--port", value])
    for args in (["--port"], ["--host", "8798"], ["--port", "8798", "--allow-remote"]):
        with pytest.raises(ValueError):
            opener.requested_port(args)


def test_port_selection_only_binds_loopback_and_only_retries_address_in_use(monkeypatch):
    import errno
    from unittest.mock import MagicMock, call

    factory = MagicMock()
    probe = factory.return_value.__enter__.return_value
    monkeypatch.setattr(opener.socket, "socket", factory)
    busy = OSError(errno.EADDRINUSE, "busy")
    probe.bind.side_effect = [busy, None]
    assert opener.available_port(None) == 8798
    assert probe.bind.call_args_list == [call(("127.0.0.1", p)) for p in (8797, 8798)]

    for requested, ports in ((9200, [9200]), (None, range(8797, 8807))):
        probe.bind.reset_mock()
        probe.bind.side_effect = busy
        with pytest.raises(ValueError):
            opener.available_port(requested)
        assert probe.bind.call_args_list == [call(("127.0.0.1", p)) for p in ports]

    probe.bind.reset_mock()
    probe.bind.side_effect = PermissionError(errno.EACCES, "denied")
    with pytest.raises(PermissionError):
        opener.available_port(None)
    probe.bind.assert_called_once_with(("127.0.0.1", 8797))
    probe.connect.assert_not_called()
    probe.connect_ex.assert_not_called()


@pytest.mark.parametrize("exit_code", [0, 2])
def test_dashboard_owns_only_its_sample_and_restores_cwd(tmp_path, monkeypatch, exit_code):
    from megalodon import cli

    original = Path.cwd()
    retained = tmp_path / "macos-evaluation-existing"
    retained.mkdir()
    monkeypatch.setattr(opener, "_require_environment", Mock())
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda _: opener.CONFIRM)
    receipt = b'{"source":"sample","status":"completed","termination_reason":"source_exhausted","processed":13}'
    sample = Mock(return_value=SimpleNamespace(stdout=receipt, returncode=0))
    monkeypatch.setattr(opener.subprocess, "run", sample)
    select_port = Mock(return_value=8798)
    monkeypatch.setattr(opener, "available_port", select_port)

    before = opener.datetime.now(opener.timezone.utc)

    def dashboard(args, *, macos_sample_since):
        assert before <= macos_sample_since <= opener.datetime.now(opener.timezone.utc)
        assert args == ["dashboard", "--host", "127.0.0.1", "--port", "8798",
                        "--require-sign-in", "--no-auto-companions"]
        assert Path.cwd() == sample.call_args.kwargs["cwd"].resolve() != retained.resolve()
        raise SystemExit(exit_code)

    run_cli = Mock(side_effect=dashboard)
    monkeypatch.setattr(cli, "main", run_cli)
    assert opener.run(tmp_path, 8798) == exit_code
    select_port.assert_called_once_with(8798)
    run_cli.assert_called_once()
    assert Path.cwd() == original
    assert list(tmp_path.iterdir()) == [retained]
