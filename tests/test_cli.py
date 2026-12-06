from __future__ import annotations

from contextlib import chdir, ExitStack, redirect_stderr, redirect_stdout
import io
import json
import os
from pathlib import Path
import shutil
import signal
import sqlite3
import subprocess
import sys
import tempfile
from threading import Timer
import time
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from megalodon import __version__
from megalodon.cli import build_parser, main
from megalodon.dashboard import serve
from megalodon.firewall import LIVE_APPLY_UNSUPPORTED
from megalodon.storage import (
    SCHEMA_V1_STATEMENTS,
    SCHEMA_VERSION,
    Store,
)


def write_config(directory: str) -> tuple[Path, Path]:
    root = Path(directory)
    database = root / "events.db"
    config = root / "settings.toml"
    config.write_text(f'[app]\ndb_path = "{database.as_posix()}"\n', encoding="utf-8")
    return config, database


class CliTests(unittest.TestCase):
    def test_version_is_available_without_selecting_a_command(self):
        output = io.StringIO()
        with redirect_stdout(output), self.assertRaises(SystemExit) as raised:
            main(["--version"])
        self.assertEqual(raised.exception.code, 0)
        self.assertEqual(output.getvalue(), f"megalodon {__version__}\n")

    def test_static_cli_starts_without_importing_runtime_modules(self):
        script = """
import sys
from megalodon.cli import main

try:
    main(sys.argv[1:])
except SystemExit as result:
    assert result.code == 0, result.code
else:
    raise AssertionError("CLI did not exit")

runtime = {
    "megalodon.config", "megalodon.dashboard_traffic", "megalodon.detector",
    "megalodon.reference", "megalodon.service", "megalodon.storage",
}
assert not (loaded := runtime.intersection(sys.modules)), sorted(loaded)
"""
        for arguments in (
            ["--version"],
            ["--help"],
            ["stage0-status"],
            ["--stage0-offline", "stage0-status"],
        ):
            with self.subTest(arguments=arguments):
                result = subprocess.run(
                    [sys.executable, "-c", script, *arguments],
                    cwd=Path(__file__).resolve().parents[1],
                    capture_output=True, text=True, timeout=10, check=False,
                )
                self.assertEqual(result.returncode, 0, result.stderr)

    def test_default_run_works_outside_the_source_checkout(self):
        with tempfile.TemporaryDirectory() as directory, chdir(directory):
            output = io.StringIO()
            with redirect_stdout(output), self.assertRaises(SystemExit) as raised:
                main(["run", "--source", "sample", "--max-events", "1"])
            self.assertEqual(raised.exception.code, 0)
            self.assertTrue((Path(directory) / "data" / "megalodon.db").is_file())
            self.assertIn('"processed": 1', output.getvalue())

    def test_explicit_missing_config_fails_without_echoing_the_path(self):
        missing = "/private/SECRET/settings.toml"
        error = io.StringIO()
        with redirect_stderr(error), self.assertRaises(SystemExit) as raised:
            main(["run", "--config", missing, "--source", "sample", "--max-events", "1"])
        self.assertEqual(raised.exception.code, 2)
        self.assertIn("configuration file could not be read", error.getvalue())
        self.assertNotIn(missing, error.getvalue())

    def test_future_database_schema_fails_with_a_fixed_cli_error(self):
        with tempfile.TemporaryDirectory() as directory:
            config, database = write_config(directory)
            with sqlite3.connect(database) as connection:
                connection.execute(f"PRAGMA user_version = {SCHEMA_VERSION + 1}")

            error = io.StringIO()
            with redirect_stderr(error), self.assertRaises(SystemExit) as raised:
                main(["run", "--config", str(config), "--source", "sample"])

            self.assertEqual(raised.exception.code, 2)
            self.assertEqual(error.getvalue(), "megalodon: STORAGE_SCHEMA:FUTURE_VERSION\n")

    def test_database_migration_is_explicit_backed_up_and_idempotent(self):
        with tempfile.TemporaryDirectory() as directory:
            config, database = write_config(directory)
            with sqlite3.connect(database) as connection:
                for statement in SCHEMA_V1_STATEMENTS:
                    connection.execute(statement)
                connection.execute("PRAGMA user_version = 1")
            if os.name == "posix":
                database.chmod(0o600)

            output = io.StringIO()
            with redirect_stdout(output), self.assertRaises(SystemExit) as raised:
                main(["database-migrate", "--config", str(config)])

            self.assertEqual(raised.exception.code, 0)
            receipt = json.loads(output.getvalue())
            self.assertEqual(receipt["status"], "migrated")
            self.assertEqual(receipt["from_version"], 1)
            self.assertEqual(receipt["to_version"], SCHEMA_VERSION)
            self.assertEqual(receipt["backup"], "created")
            self.assertNotIn(str(database), output.getvalue())
            self.assertNotIn(directory, output.getvalue())
            with Store(database):
                pass

            output = io.StringIO()
            with redirect_stdout(output), self.assertRaises(SystemExit) as raised:
                main(["database-migrate", "--config", str(config)])
            self.assertEqual(raised.exception.code, 0)
            self.assertEqual(json.loads(output.getvalue())["status"], "already_current")

    def test_dashboard_parser_accepts_bounded_view_overrides(self):
        args = build_parser().parse_args(
            ["dashboard", "--refresh-seconds", "12", "--event-limit", "125", "--open-browser"]
        )
        self.assertEqual(args.refresh_seconds, 12)
        self.assertEqual(args.event_limit, 125)
        self.assertTrue(args.open_browser)

    def test_run_parser_accepts_bounded_elapsed_deadline(self):
        args = build_parser().parse_args(["run", "--max-seconds", "120"])
        self.assertEqual(args.max_seconds, 120)

    def test_cli_integer_options_reject_coercion_and_out_of_range_values(self):
        invalid_argv = (
            ["run", "--max-events", "0"],
            ["run", "--max-events", "-1"],
            ["run", "--max-events", "1.9"],
            ["run", "--max-events", "10000001"],
            ["run", "--max-seconds", "0"],
            ["run", "--max-seconds", "-1"],
            ["run", "--max-seconds", "1.9"],
            ["run", "--max-seconds", "86401"],
            ["dashboard", "--port", "0"],
            ["dashboard", "--port", "65536"],
            ["dashboard", "--refresh-seconds", "1"],
            ["dashboard", "--event-limit", "201"],
        )
        for argv in invalid_argv:
            with self.subTest(argv=argv), redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as raised:
                    build_parser().parse_args(argv)
                self.assertEqual(raised.exception.code, 2)

    def test_oversized_cli_integers_have_bounded_errors_before_configuration(self):
        options = (
            (["run", "--max-events"], "max-events"),
            (["run", "--max-seconds"], "max-seconds"),
            (["dashboard", "--port"], "port"),
            (["dashboard", "--refresh-seconds"], "refresh-seconds"),
            (["hud", "--event-limit"], "event-limit"),
            (["database-reconcile"], "run-id"),
        )
        value = "9" * 5000
        with patch("megalodon.cli._load", side_effect=AssertionError("unexpected I/O")):
            for argv, name in options:
                error = io.StringIO()
                with self.subTest(option=name), redirect_stderr(error):
                    with self.assertRaises(SystemExit) as raised:
                        main([*argv, value])
                self.assertEqual(raised.exception.code, 2)
                self.assertIn(f"{name} must be between", error.getvalue())
                self.assertNotIn(value, error.getvalue())
                self.assertLess(len(error.getvalue()), 1024)

    def test_cli_integer_leading_zeroes_do_not_hit_python_conversion_limit(self):
        args = build_parser().parse_args(["run", "--max-events", "0" * 5000 + "1"])
        self.assertEqual(args.max_events, 1)

    def test_non_sample_sources_require_limit_before_configuration_or_io(self):
        def forbidden(*_args, **_kwargs):
            raise AssertionError("unbounded source must refuse before I/O")

        patches = (
            patch("megalodon.cli._load", side_effect=forbidden),
            patch("megalodon.storage.Store", side_effect=forbidden),
            patch("megalodon.cli._events_for", side_effect=forbidden),
            patch("socket.socket", side_effect=forbidden),
            patch("socket.create_connection", side_effect=forbidden),
            patch("socket.getaddrinfo", side_effect=forbidden),
            patch.object(subprocess, "run", side_effect=forbidden),
            patch.object(subprocess, "Popen", side_effect=forbidden),
        )
        with ExitStack() as stack:
            for context in patches:
                stack.enter_context(context)
            for source in ("jsonl", "scapy"):
                output = io.StringIO()
                error = io.StringIO()
                with (
                    self.subTest(source=source),
                    redirect_stdout(output),
                    redirect_stderr(error),
                    self.assertRaises(SystemExit) as raised,
                ):
                    main(["run", "--source", source])
                self.assertEqual(raised.exception.code, 2)
                self.assertEqual(output.getvalue(), "")
                self.assertEqual(
                    error.getvalue(),
                    "megalodon: jsonl and scapy sources require --max-events "
                    "between 1 and 10000000\n",
                )

    def test_unsupported_deadline_refuses_before_configuration_or_io(self):
        def forbidden(*_args, **_kwargs):
            raise AssertionError("unsupported deadline must refuse before I/O")

        patches = (
            patch("megalodon.cli._run_deadline_supported", return_value=False),
            patch("megalodon.cli._load", side_effect=forbidden),
            patch("megalodon.storage.Store", side_effect=forbidden),
            patch("megalodon.cli._events_for", side_effect=forbidden),
            patch("socket.socket", side_effect=forbidden),
            patch("socket.create_connection", side_effect=forbidden),
            patch("socket.getaddrinfo", side_effect=forbidden),
            patch.object(subprocess, "run", side_effect=forbidden),
            patch.object(subprocess, "Popen", side_effect=forbidden),
        )
        with ExitStack() as stack:
            for context in patches:
                stack.enter_context(context)
            output, error = io.StringIO(), io.StringIO()
            with (
                redirect_stdout(output),
                redirect_stderr(error),
                self.assertRaises(SystemExit) as raised,
            ):
                main(["run", "--source", "sample", "--max-seconds", "1"])

        self.assertEqual(raised.exception.code, 2)
        self.assertEqual(output.getvalue(), "")
        self.assertEqual(
            error.getvalue(),
            "megalodon: max-seconds requires a Linux runtime with SIGALRM, "
            "ITIMER_REAL, pthread_sigmask, sigpending, and procfs thread "
            "inspection\n",
        )

    @unittest.skipUnless(
        hasattr(signal, "SIGALRM")
        and hasattr(signal, "ITIMER_REAL")
        and hasattr(signal, "setitimer")
        and hasattr(signal, "pthread_sigmask"),
        "POSIX interval timers required",
    )
    def test_blocked_deadline_signal_refuses_before_configuration_or_io(self):
        def forbidden(*_args, **_kwargs):
            raise AssertionError("blocked deadline signal must refuse before I/O")

        patches = (
            patch.object(signal, "pthread_sigmask", return_value={signal.SIGALRM}),
            patch("megalodon.cli._load", side_effect=forbidden),
            patch("megalodon.storage.Store", side_effect=forbidden),
            patch("megalodon.cli._events_for", side_effect=forbidden),
            patch("socket.socket", side_effect=forbidden),
            patch("socket.create_connection", side_effect=forbidden),
            patch("socket.getaddrinfo", side_effect=forbidden),
            patch.object(subprocess, "run", side_effect=forbidden),
            patch.object(subprocess, "Popen", side_effect=forbidden),
        )
        with ExitStack() as stack:
            for context in patches:
                stack.enter_context(context)
            output, error = io.StringIO(), io.StringIO()
            with (
                redirect_stdout(output),
                redirect_stderr(error),
                self.assertRaises(SystemExit) as raised,
            ):
                main(["run", "--source", "sample", "--max-seconds", "1"])

        self.assertEqual(raised.exception.code, 2)
        self.assertEqual(output.getvalue(), "")
        self.assertEqual(
            error.getvalue(),
            "megalodon: max-seconds requires SIGALRM to be unblocked\n",
        )

    @unittest.skipUnless(
        hasattr(signal, "SIGALRM")
        and hasattr(signal, "ITIMER_REAL")
        and hasattr(signal, "setitimer")
        and hasattr(signal, "pthread_sigmask")
        and hasattr(signal, "sigpending"),
        "POSIX interval timers required",
    )
    def test_pending_deadline_signal_refuses_before_configuration_or_io(self):
        def forbidden(*_args, **_kwargs):
            raise AssertionError("pending deadline signal must refuse before I/O")

        patches = (
            patch.object(signal, "pthread_sigmask", return_value=set()),
            patch.object(signal, "sigpending", return_value={signal.SIGALRM}),
            patch("megalodon.cli._require_single_threaded_run_deadline"),
            patch("megalodon.cli._load", side_effect=forbidden),
            patch("megalodon.storage.Store", side_effect=forbidden),
            patch("megalodon.cli._events_for", side_effect=forbidden),
            patch("socket.socket", side_effect=forbidden),
            patch("socket.create_connection", side_effect=forbidden),
            patch("socket.getaddrinfo", side_effect=forbidden),
            patch.object(subprocess, "run", side_effect=forbidden),
            patch.object(subprocess, "Popen", side_effect=forbidden),
        )
        with ExitStack() as stack:
            for context in patches:
                stack.enter_context(context)
            output, error = io.StringIO(), io.StringIO()
            with (
                redirect_stdout(output),
                redirect_stderr(error),
                self.assertRaises(SystemExit) as raised,
            ):
                main(["run", "--source", "sample", "--max-seconds", "1"])

        self.assertEqual(raised.exception.code, 2)
        self.assertEqual(output.getvalue(), "")
        self.assertEqual(
            error.getvalue(),
            "megalodon: max-seconds cannot start with a pending SIGALRM\n",
        )

    @unittest.skipUnless(
        hasattr(signal, "SIGALRM")
        and hasattr(signal, "ITIMER_REAL")
        and hasattr(signal, "setitimer")
        and hasattr(signal, "pthread_sigmask"),
        "POSIX interval timers required",
    )
    def test_multithreaded_deadline_refuses_before_configuration_or_io(self):
        def forbidden(*_args, **_kwargs):
            raise AssertionError("multithreaded deadline must refuse before I/O")

        patches = (
            patch(
                "megalodon.cli._require_single_threaded_run_deadline",
                side_effect=ValueError(
                    "max-seconds requires a single-threaded process"
                ),
            ),
            patch("megalodon.cli._load", side_effect=forbidden),
            patch("megalodon.storage.Store", side_effect=forbidden),
            patch("megalodon.cli._events_for", side_effect=forbidden),
            patch("socket.socket", side_effect=forbidden),
            patch("socket.create_connection", side_effect=forbidden),
            patch("socket.getaddrinfo", side_effect=forbidden),
            patch.object(subprocess, "run", side_effect=forbidden),
            patch.object(subprocess, "Popen", side_effect=forbidden),
        )
        with ExitStack() as stack:
            for context in patches:
                stack.enter_context(context)
            output, error = io.StringIO(), io.StringIO()
            with (
                redirect_stdout(output),
                redirect_stderr(error),
                self.assertRaises(SystemExit) as raised,
            ):
                main(["run", "--source", "sample", "--max-seconds", "1"])

        self.assertEqual(raised.exception.code, 2)
        self.assertEqual(output.getvalue(), "")
        self.assertEqual(
            error.getvalue(),
            "megalodon: max-seconds requires a single-threaded process\n",
        )

    def test_scapy_deadline_refuses_before_configuration_or_io(self):
        def forbidden(*_args, **_kwargs):
            raise AssertionError("threaded scapy deadline must refuse before I/O")

        patches = (
            patch("megalodon.cli._require_run_deadline_support", side_effect=forbidden),
            patch("megalodon.cli._load", side_effect=forbidden),
            patch("megalodon.storage.Store", side_effect=forbidden),
            patch("megalodon.cli._events_for", side_effect=forbidden),
            patch("socket.socket", side_effect=forbidden),
            patch("socket.create_connection", side_effect=forbidden),
            patch("socket.getaddrinfo", side_effect=forbidden),
            patch.object(subprocess, "run", side_effect=forbidden),
            patch.object(subprocess, "Popen", side_effect=forbidden),
        )
        with ExitStack() as stack:
            for context in patches:
                stack.enter_context(context)
            output, error = io.StringIO(), io.StringIO()
            with (
                redirect_stdout(output),
                redirect_stderr(error),
                self.assertRaises(SystemExit) as raised,
            ):
                main(
                    [
                        "run",
                        "--source",
                        "scapy",
                        "--max-events",
                        "1",
                        "--max-seconds",
                        "1",
                    ]
                )

        self.assertEqual(raised.exception.code, 2)
        self.assertEqual(output.getvalue(), "")
        self.assertEqual(
            error.getvalue(),
            "megalodon: max-seconds is unavailable for threaded scapy capture\n",
        )

    @unittest.skipUnless(
        hasattr(signal, "SIGALRM")
        and hasattr(signal, "ITIMER_REAL")
        and hasattr(signal, "setitimer")
        and hasattr(signal, "pthread_sigmask"),
        "POSIX interval timers required",
    )
    def test_posix_deadline_interrupts_blocked_stdin_and_preserves_prefix(self):
        with tempfile.TemporaryDirectory() as directory:
            config, database = write_config(directory)
            root = Path(__file__).resolve().parents[1]
            process = subprocess.Popen(
                [
                    sys.executable,
                    "-m",
                    "megalodon",
                    "run",
                    "--config",
                    str(config),
                    "--source",
                    "jsonl",
                    "--max-events",
                    "100",
                    "--max-seconds",
                    "1",
                ],
                cwd=root,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                self.assertIsNotNone(process.stdin)
                process.stdin.write(
                    json.dumps(
                        {
                            "observed_at": "2026-01-01T00:00:00Z",
                            "src_ip": "192.0.2.1",
                            "dst_ip": "198.51.100.2",
                            "protocol": "TCP",
                        }
                    )
                    + "\n"
                )
                process.stdin.flush()
                self.assertEqual(process.wait(timeout=5), 2)
                output = process.stdout.read()
                error = process.stderr.read()
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait()
                if process.stdin is not None:
                    process.stdin.close()
                if process.stdout is not None:
                    process.stdout.close()
                if process.stderr is not None:
                    process.stderr.close()

            self.assertEqual(output, "")
            self.assertEqual(
                error, "megalodon: ingestion failed (CAPTURE_ERROR)\n"
            )
            with sqlite3.connect(database) as connection:
                self.assertEqual(
                    connection.execute(
                        "SELECT status, processed_count, failure_code, "
                        "termination_reason FROM ingestion_runs"
                    ).fetchone(),
                    ("failed", 1, "CAPTURE_ERROR", "failed"),
                )
                self.assertEqual(
                    connection.execute(
                        "SELECT COUNT(*) FROM ingestion_run_events"
                    ).fetchone()[0],
                    1,
                )

    def test_config_selected_non_sample_source_refuses_before_store(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "settings.toml"
            config.write_text('[capture]\nsource = "jsonl"\n', encoding="utf-8")
            output = io.StringIO()
            error = io.StringIO()
            with (
                patch("megalodon.storage.Store", side_effect=AssertionError("store opened")),
                patch("megalodon.cli._events_for", side_effect=AssertionError("source opened")),
                redirect_stdout(output),
                redirect_stderr(error),
                self.assertRaises(SystemExit) as raised,
            ):
                main(["run", "--config", str(config)])
            self.assertEqual(raised.exception.code, 2)
            self.assertEqual(output.getvalue(), "")
            self.assertIn("require --max-events", error.getvalue())
            self.assertFalse((Path(directory) / "data").exists())

    def test_firewall_plan_is_logged_without_subprocess(self):
        with tempfile.TemporaryDirectory() as directory:
            config, database = write_config(directory)
            with patch.object(subprocess, "run") as run:
                with redirect_stdout(io.StringIO()):
                    with self.assertRaises(SystemExit) as raised:
                        main(["firewall-plan", "8.8.8.8", "--reason", "review", "--config", str(config)])
            self.assertEqual(raised.exception.code, 0)
            run.assert_not_called()
            with Store(database) as store:
                action = store.connection.execute(
                    "SELECT action, status, target FROM actions ORDER BY id DESC LIMIT 1"
                ).fetchone()
                self.assertEqual(tuple(action), ("block", "planned", "8.8.8.8"))

    def test_firewall_plans_at_storage_high_water_have_a_fixed_refusal(self):
        with tempfile.TemporaryDirectory() as directory:
            config, database = write_config(directory)
            with config.open("a", encoding="utf-8") as handle:
                handle.write("[storage]\nmax_database_bytes = 1048576\n")
            Store(database).close()
            # About 1 MiB of audit rows in one transaction: past the 1 MiB
            # budget less the one-write reserve.
            connection = sqlite3.connect(database)
            with connection:
                connection.executemany(
                    "INSERT INTO actions (created_at, action, target, status, reason, "
                    "expires_at, details_json) VALUES (?, 'block', '192.0.2.1', "
                    "'planned', 'fill', NULL, ?)",
                    [("2026-01-01T00:00:00+00:00", json.dumps({"message": "x" * 4000}))]
                    * 250,
                )
            connection.close()
            for argv in (
                ["firewall-plan", "8.8.8.8"],
                ["block", "8.8.8.8", "--reason", "review"],
            ):
                with self.subTest(command=argv[0]):
                    output, error = io.StringIO(), io.StringIO()
                    with (
                        redirect_stdout(output),
                        redirect_stderr(error),
                        self.assertRaises(SystemExit) as raised,
                    ):
                        main([*argv, "--config", str(config)])
                    self.assertEqual(raised.exception.code, 2)
                    self.assertEqual(output.getvalue(), "")
                    self.assertEqual(
                        error.getvalue(), "megalodon: STORAGE_CAPACITY:HIGH_WATER\n"
                    )
            with sqlite3.connect(database) as connection:
                self.assertEqual(
                    connection.execute("SELECT COUNT(*) FROM actions").fetchone()[0], 250
                )

    def test_reconciliation_commands_report_fixed_storage_failures(self):
        commands = (
            (
                ["database-reconcile", "1", "--started-at", "2026-01-01T00:00:00+00:00"],
                "mark_ingestion_run_reconciliation_required",
            ),
            (["database-reconciliation-status"], "pending_ingestion_reconciliation"),
        )
        failures = (
            # A concurrent local writer holding the write lock past the wait.
            (sqlite3.OperationalError("database is locked"), "storage operation failed"),
            (OSError("/private/SECRET/events.db"), "I/O operation failed"),
        )
        with tempfile.TemporaryDirectory() as directory:
            config, database = write_config(directory)
            Store(database).close()
            for argv, method in commands:
                for failure, message in failures:
                    with self.subTest(command=argv[0], failure=type(failure).__name__):
                        output, error = io.StringIO(), io.StringIO()
                        with (
                            patch.object(Store, method, side_effect=failure),
                            redirect_stdout(output),
                            redirect_stderr(error),
                            self.assertRaises(SystemExit) as raised,
                        ):
                            main([*argv, "--config", str(config)])
                        self.assertEqual(raised.exception.code, 2)
                        self.assertEqual(output.getvalue(), "")
                        self.assertEqual(error.getvalue(), f"megalodon: {message}\n")

    def test_source_specific_run_options_refuse_before_store(self):
        with tempfile.TemporaryDirectory() as directory:
            config, database = write_config(directory)
            jsonl_config = Path(directory) / "jsonl.toml"
            jsonl_config.write_text(
                f'[app]\ndb_path = "{database.as_posix()}"\n[capture]\nsource = "jsonl"\n',
                encoding="utf-8",
            )
            events = Path(directory) / "events.jsonl"
            events.write_text("", encoding="utf-8")
            input_refusal = "megalodon: --input is only valid with the jsonl source\n"
            interface_refusal = "megalodon: --interface is only valid with the scapy source\n"
            demo_refusal = "megalodon: --demo-threat is only valid with the sample source\n"
            cases = (
                # The configured default source is the synthetic sample.
                (config, ["--input", str(events)], input_refusal),
                (config, ["--source", "sample", "--input", str(events)], input_refusal),
                (config, ["--source", "sample", "--interface", "eth0"], interface_refusal),
                (
                    config,
                    ["--source", "jsonl", "--max-events", "1", "--interface", "eth0"],
                    interface_refusal,
                ),
                (
                    config,
                    ["--source", "jsonl", "--max-events", "1", "--demo-threat"],
                    demo_refusal,
                ),
                (
                    config,
                    ["--source", "scapy", "--max-events", "1", "--input", str(events)],
                    input_refusal,
                ),
                (jsonl_config, ["--max-events", "1", "--demo-threat"], demo_refusal),
            )
            for selected_config, argv, message in cases:
                with self.subTest(argv=argv):
                    output, error = io.StringIO(), io.StringIO()
                    with (
                        patch("megalodon.storage.Store", side_effect=AssertionError("store opened")),
                        patch("megalodon.cli._events_for", side_effect=AssertionError("source opened")),
                        redirect_stdout(output),
                        redirect_stderr(error),
                        self.assertRaises(SystemExit) as raised,
                    ):
                        main(["run", *argv, "--config", str(selected_config)])
                    self.assertEqual(raised.exception.code, 2)
                    self.assertEqual(output.getvalue(), "")
                    self.assertEqual(error.getvalue(), message)
            self.assertFalse(database.exists())

    def test_deeply_nested_ai_tool_request_is_an_invalid_request_receipt(self):
        with tempfile.TemporaryDirectory() as directory:
            config, database = write_config(directory)
            output, error = io.StringIO(), io.StringIO()
            with (
                redirect_stdout(output),
                redirect_stderr(error),
                self.assertRaises(SystemExit) as raised,
            ):
                main(["ai", "tool", "--request", "[" * 1500, "--config", str(config)])
            self.assertEqual(raised.exception.code, 1)
            self.assertEqual(error.getvalue(), "")
            result = json.loads(output.getvalue())
            self.assertEqual(
                (result["state"], result["error_code"]), ("failed", "INVALID_REQUEST")
            )
            receipts = database.with_name("megalodon-ai-receipts.db")
            with sqlite3.connect(receipts) as connection:
                self.assertGreater(
                    connection.execute("SELECT COUNT(*) FROM ai_receipt_events").fetchone()[0], 0
                )

    @unittest.skipUnless(
        hasattr(signal, "pthread_sigmask") and hasattr(signal, "SIGTERM"),
        "POSIX signal masking required",
    )
    def test_signal_during_terminal_receipt_write_never_leaves_it_running(self):
        # One accepted event with a detection, whose log line is written only
        # after its transaction commits; no reader polls the live database.
        event = json.dumps(
            {
                "observed_at": "2026-01-01T00:00:00Z",
                "src_ip": "8.8.8.8",
                "dst_ip": "192.0.2.20",
                "protocol": "DNS",
                "src_port": 5353,
                "dst_port": 53,
                "dns_query_length": 80,
                "byte_count": 300,
            }
        )
        root = Path(__file__).resolve().parents[1]
        cases = (
            # A signal while the success receipt waits for another writer's lock.
            ("finish", signal.SIGINT, 130, ("completed", "source_exhausted")),
            ("finish", signal.SIGTERM, 143, ("completed", "source_exhausted")),
            # Ctrl-C during intake, then again while the interrupted receipt waits.
            ("double", signal.SIGINT, 130, ("failed", "interrupted")),
        )
        for mode, signum, expected_code, expected_receipt in cases:
            with self.subTest(mode=mode, signum=signum), tempfile.TemporaryDirectory() as directory:
                config, database = write_config(directory)
                process = subprocess.Popen(
                    [
                        sys.executable, "-m", "megalodon", "run", "--config", str(config),
                        "--source", "jsonl", "--max-events", "100",
                    ],
                    cwd=root,
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                watchdog = Timer(30, process.kill)
                watchdog.start()
                holder = None
                try:
                    process.stdin.write(event + "\n")
                    process.stdin.flush()
                    self.assertIn("DNS_TUNNELING", process.stderr.readline())
                    self.assertIsNone(process.poll())
                    holder = sqlite3.connect(database, isolation_level=None)
                    holder.execute("BEGIN IMMEDIATE")
                    if mode == "finish":
                        process.stdin.close()
                    else:
                        process.send_signal(signal.SIGINT)
                    time.sleep(1.0)
                    process.send_signal(signum)
                    time.sleep(0.5)
                    holder.execute("ROLLBACK")
                    holder.close()
                    holder = None
                    self.assertEqual(process.wait(timeout=20), expected_code)
                    output = process.stdout.read()
                    error = process.stderr.read()
                finally:
                    watchdog.cancel()
                    if holder is not None:
                        holder.close()
                    if process.poll() is None:
                        process.kill()
                        process.wait()
                    for stream in (process.stdin, process.stdout, process.stderr):
                        if stream is not None and not stream.closed:
                            stream.close()
                self.assertEqual(output, "")
                self.assertNotIn("Traceback", error)
                self.assertIn("megalodon: ingestion interrupted", error)
                connection = sqlite3.connect(database)
                try:
                    self.assertEqual(
                        connection.execute(
                            "SELECT status, termination_reason FROM ingestion_runs"
                        ).fetchall(),
                        [expected_receipt],
                    )
                finally:
                    connection.close()

    def test_live_apply_cli_routes_refuse_before_config_host_or_process_work(self):
        def forbidden(*_args, **_kwargs):
            raise AssertionError("live apply must refuse before config, host, or process work")

        commands = (
            [
                "block",
                "not-an-ip",
                "--reason",
                "",
                "--apply",
                "--confirm",
                "WRONG",
                "--config",
                "/private/SECRET/settings.toml",
            ],
            [
                "firewall-install",
                "--apply",
                "--confirm",
                "WRONG",
                "--config",
                "/private/SECRET/settings.toml",
            ],
        )
        patches = (
            patch("megalodon.cli._load", side_effect=forbidden),
            patch("megalodon.cli.NftablesFirewall", side_effect=forbidden),
            patch.object(os, "geteuid", side_effect=forbidden, create=True),
            patch.object(os, "system", side_effect=forbidden),
            patch.object(shutil, "which", side_effect=forbidden),
            patch.object(subprocess, "run", side_effect=forbidden),
            patch.object(subprocess, "Popen", side_effect=forbidden),
        )
        with ExitStack() as stack:
            for context in patches:
                stack.enter_context(context)
            for command in commands:
                output = io.StringIO()
                error = io.StringIO()
                with self.subTest(command=command), redirect_stdout(output), redirect_stderr(error):
                    with self.assertRaises(SystemExit) as raised:
                        main(command)
                self.assertEqual(raised.exception.code, 2)
                self.assertEqual(output.getvalue(), "")
                self.assertEqual(error.getvalue(), f"megalodon: {LIVE_APPLY_UNSUPPORTED}\n")
                self.assertNotIn("/private/SECRET", error.getvalue())

    def test_live_apply_refuses_before_required_block_argument_validation(self):
        commands = (
            ["block", "--apply"],
            ["block", "--app"],
            ["block", "8.8.8.8", "--apply"],
            ["block", "--reason", "review", "--apply"],
        )
        for command in commands:
            output = io.StringIO()
            error = io.StringIO()
            with self.subTest(command=command), redirect_stdout(output), redirect_stderr(error):
                with self.assertRaises(SystemExit) as raised:
                    main(command)
            self.assertEqual(raised.exception.code, 2)
            self.assertEqual(output.getvalue(), "")
            self.assertEqual(error.getvalue(), f"megalodon: {LIVE_APPLY_UNSUPPORTED}\n")

    def test_live_apply_preflight_uses_process_arguments(self):
        error = io.StringIO()
        with (
            patch.object(sys, "argv", ["megalodon", "block", "--apply"]),
            redirect_stderr(error),
            self.assertRaises(SystemExit) as raised,
        ):
            main()
        self.assertEqual(raised.exception.code, 2)
        self.assertEqual(error.getvalue(), f"megalodon: {LIVE_APPLY_UNSUPPORTED}\n")

    def test_top_level_option_terminator_does_not_bypass_live_apply_preflight(self):
        commands = (
            ["--", "block", "--apply"],
            ["--", "firewall-install", "--apply"],
        )
        for command in commands:
            output = io.StringIO()
            error = io.StringIO()
            with self.subTest(command=command), redirect_stdout(output), redirect_stderr(error):
                with self.assertRaises(SystemExit) as raised:
                    main(command)
            self.assertEqual(raised.exception.code, 2)
            self.assertEqual(output.getvalue(), "")
            self.assertEqual(error.getvalue(), f"megalodon: {LIVE_APPLY_UNSUPPORTED}\n")

    def test_non_apply_block_still_uses_normal_argument_validation(self):
        error = io.StringIO()
        with redirect_stderr(error), self.assertRaises(SystemExit) as raised:
            main(["block", "8.8.8.8"])
        self.assertEqual(raised.exception.code, 2)
        self.assertIn("the following arguments are required: --reason", error.getvalue())
        self.assertNotIn(LIVE_APPLY_UNSUPPORTED, error.getvalue())

    def test_apply_text_after_subcommand_option_terminator_is_not_preflighted(self):
        commands = (
            ["block", "--", "--apply"],
            ["--", "block", "--", "--apply"],
            ["firewall-install", "--", "--apply"],
            ["--", "firewall-install", "--", "--apply"],
        )
        for command in commands:
            error = io.StringIO()
            with self.subTest(command=command), redirect_stderr(error):
                with self.assertRaises(SystemExit) as raised:
                    main(command)
            self.assertEqual(raised.exception.code, 2)
            self.assertIn("usage: megalodon", error.getvalue())
            self.assertNotIn(LIVE_APPLY_UNSUPPORTED, error.getvalue())

    def test_live_apply_refusal_creates_no_store_or_action_row(self):
        with tempfile.TemporaryDirectory() as directory, chdir(directory):
            error = io.StringIO()
            with redirect_stderr(error), self.assertRaises(SystemExit) as raised:
                main(["block", "not-an-ip", "--reason", "", "--apply"])
            self.assertEqual(raised.exception.code, 2)
            self.assertFalse((Path(directory) / "data").exists())

        with tempfile.TemporaryDirectory() as directory:
            config, database = write_config(directory)
            with Store(database) as store:
                before = store.connection.execute("SELECT COUNT(*) FROM actions").fetchone()[0]
            with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as raised:
                main(["firewall-install", "--apply", "--config", str(config)])
            self.assertEqual(raised.exception.code, 2)
            with Store(database) as store:
                after = store.connection.execute("SELECT COUNT(*) FROM actions").fetchone()[0]
            self.assertEqual((before, after), (0, 0))

    def test_multiline_install_plan_is_safely_summarized_in_audit_details(self):
        with tempfile.TemporaryDirectory() as directory:
            config, database = write_config(directory)
            with redirect_stdout(io.StringIO()):
                with self.assertRaises(SystemExit) as raised:
                    main(["firewall-install", "--config", str(config)])
            self.assertEqual(raised.exception.code, 0)
            with Store(database) as store:
                details = store.connection.execute(
                    "SELECT details_json FROM actions ORDER BY id DESC LIMIT 1"
                ).fetchone()[0]
            self.assertIn("operation plan omitted from audit details", details)

    def test_remote_dashboard_requires_explicit_opt_in(self):
        with tempfile.TemporaryDirectory() as directory:
            with Store(Path(directory) / "events.db") as store:
                with self.assertRaises(ValueError):
                    serve(store, "0.0.0.0", 8787)

    def test_disabled_dashboard_does_not_bind(self):
        with tempfile.TemporaryDirectory() as directory:
            with Store(Path(directory) / "events.db") as store:
                with self.assertRaises(ValueError):
                    serve(store, "127.0.0.1", 8787, enabled=False)


@pytest.mark.parametrize("argv", [
    ["timeline", "list", "--hours", "0"],
    ["timeline", "list", "--hours", "-5"],
    ["timeline", "list", "--hours", "99999999999999999999"],
    ["fleet", "timeline", "--hours", "0"],
    ["fleet", "status", "--hours", "0"],
    ["fleet", "status", "--max-gap", "-1"],
    ["fleet", "serve", "--max-gap", "-5"],
    ["heartbeat", "monitor", "--key-file", "k", "--max-gap", "99999999999"],
    ["commands", "show", "--limit", "0"],
    ["rootkit", "check", "--max-pid", "0"],
    ["report", "--hours", "8785"],
    ["review", "--hours", "0"],
])
def test_a_count_of_hours_lines_or_seconds_is_refused_outside_its_range(argv, capsys):
    """`timeline list --hours` past a date stopped with a traceback; zero or less read as nothing (`commands show
    --limit 0` listed every line) or as every machine silent, and `rootkit check --max-pid 0` probed no process."""
    with pytest.raises(SystemExit) as exit_:
        build_parser().parse_args(argv)
    assert exit_.value.code == 2 and "must be" in capsys.readouterr().err


@pytest.mark.parametrize("command", [["listeners", "watch"], ["ancestry", "watch"], ["devices", "watch"],
                                     ["egress", "watch"]])
@pytest.mark.parametrize("value", ["-1", "0", "nan", "inf", "soon"])
def test_a_watch_waits_a_real_number_of_seconds(command, value, capsys):
    """A negative interval stopped the watch with a traceback when it first slept, nan and inf too, and 0 checked
    without ever waiting."""
    with pytest.raises(SystemExit) as exit_:
        build_parser().parse_args([*command, "--interval", value])
    assert exit_.value.code == 2 and "interval must be" in capsys.readouterr().err
    assert build_parser().parse_args([*command, "--interval", "0.5"]).interval == 0.5


def test_egress_learns_for_a_real_number_of_minutes(capsys):
    for value in ("-5", "nan", "inf", "20000"):
        with pytest.raises(SystemExit):
            build_parser().parse_args(["egress", "learn", "--minutes", value])
        assert "minutes must be" in capsys.readouterr().err
    assert build_parser().parse_args(["egress", "learn", "--minutes", "90"]).minutes == 90


def test_the_widest_windows_are_still_taken(capsys):
    parser = build_parser()
    assert parser.parse_args(["timeline", "list", "--hours", "1000000"]).hours == 1_000_000
    assert parser.parse_args(["fleet", "status", "--max-gap", "60"]).max_gap == 60
    assert parser.parse_args(["heartbeat", "monitor", "--key-file", "k", "--max-gap", "0"]).max_gap == 0, \
        "0: any gap is silence"
    assert parser.parse_args(["report", "--hours", "8784"]).hours == 8784
    from megalodon import timeline as tl
    assert tl.text(dict(action="list", hours=1, incidents=[])) == "No incidents in the last 1 hour.\n"


def test_an_alert_with_one_finding_says_one_finding(tmp_path, monkeypatch, capsys):
    """Every check's alert said "1 hardening findings: ...", "1 exposed secrets: ..." on the phone it reached."""
    from megalodon import cli, hardening_drift as hd
    monkeypatch.setenv("HOME", str(tmp_path))
    sent = []
    monkeypatch.setattr(cli, "_alert_dispatcher", lambda args: SimpleNamespace(submit=sent.extend))
    found = dict(rule_id="CAPABILITY_ADDED", severity="HIGH", detail="/usr/bin/x gained cap_setuid",
                 techniques=["T1548"])
    for count, said in ((1, "1 hardening finding: "), (2, "2 hardening findings: ")):
        monkeypatch.setattr(hd, "check", lambda manifest: dict(findings=[found] * count, gaps=[]))
        with pytest.raises(SystemExit):
            main(["hardening", "check", "--alert", "--manifest", str(tmp_path / "h.json")])
        assert sent.pop().message.startswith(said)
    assert cli._count(1, "exposed secret") == "1 exposed secret" and cli._count(0, "open door") == "0 open doors"
