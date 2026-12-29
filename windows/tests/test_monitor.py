"""Run with MEGALODON's Python and -I -B. Native and GUI tests are opt-in."""
from pathlib import Path
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import sysconfig
import tempfile
import unittest
import venv
from unittest import mock

if "--installed" in sys.argv:
    sys.argv.remove("--installed")
else:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
NATIVE = "--native" in sys.argv
GUI = "--gui" in sys.argv
sys.argv[:] = [arg for arg in sys.argv if arg not in ("--gui", "--native")]
from megalodon_windows.native import Adapter, Endpoint, Snapshot, WindowsSource, parse_table, TABLES
from megalodon_windows.engine import Live, Demo, Review, Totals, scope


def fixture(count=0, gaps=()):
    rows = [Endpoint("TCPv4", "192.0.2.10", 49400, "198.51.100.5", 443, "Established", 50),
            Endpoint("UDPv6", "::", 1234, "", 0, "Bound", 51)]
    if count:
        rows.append(Endpoint("TCPv4", "127.0.0.1", 5005, "", 0, "Listening", 50))
    return Snapshot(rows, {50: "sample.exe"}, [
        Adapter(1, "Ethernet", 500 + count * 300, 80 + 10 * count, True),
        Adapter(2, "Test tunnel", 30000, 125, False)], gaps)


class Simulated:
    def __init__(self):
        self.calls = 0

    def sample(self):
        snap = fixture(self.calls)
        self.calls += 1
        return snap


class SetupPolicyTests(unittest.TestCase):
    """Check the checkout without launching PowerShell or changing a workstation."""

    def test_setup_uses_existing_policy(self):
        root = Path(__file__).resolve().parents[2]
        for name, suffix in (("Start", ""), ("Setup", " -Setup")):
            with self.subTest(name=name):
                cmd = (root / f"{name}-MEGALODON-Windows.cmd").read_text(encoding="ascii")
                calls = [line for line in cmd.splitlines() if "powershell.exe" in line.lower()]
                self.assertEqual(calls, [
                    r'"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile '
                    r'-File "windows\Start-MEGALODON.ps1"' + suffix])
                self.assertNotRegex(cmd.lower(), r"unblock|executionpolicy")
                self.assertIn("leave download protections and execution policy intact", cmd.lower())
                self.assertIn('if "%RESULT%"=="0" exit /b 0', cmd)
                self.assertTrue(cmd.rstrip().endswith("exit /b %RESULT%"))
        for relative in ("windows/Start-MEGALODON.ps1", "windows/Install-MEGALODON.ps1",
                         "windows/WINDOWS-MONITOR.md", "docs/windows-field-guide.md"):
            with self.subTest(path=relative):
                text = (root / relative).read_text(encoding="utf-8").lower()
                self.assertIn("-noprofile -file", text)
                self.assertNotRegex(text.replace("get-executionpolicy", ""), r"executionpolicy|unblock-file\b|\s-ep\b")


class UpdateTests(unittest.TestCase):
    def setUp(self):
        from megalodon_windows import updates
        self.read_revision = updates.revision
        self.enterContext(mock.patch.object(updates, "revision", return_value="a" * 40))
        self.job = updates.DesktopUpdates()
        self.rules = self.job.rules = mock.Mock(process=None, succeeded=True, message="ET Open validated")
        self.launch = self.enterContext(mock.patch.object(updates.subprocess, "Popen"))

    def test_build_dialog_uses_startup_receipt_without_starting_jobs(self):
        from megalodon_windows import ui
        monitor = mock.Mock(rule_update=self.job)
        with mock.patch.object(ui.messagebox, "showinfo") as show:
            ui.Monitor.show_build(monitor)
            self.assertIn("a" * 40, show.call_args.args[1])
            self.assertIn("cannot verify authenticity", show.call_args.args[1])
            self.job.running = ""
            ui.Monitor.show_build(monitor)
            self.assertIn("unknown", show.call_args.args[1])
            self.assertNotIn("a" * 40, show.call_args.args[1])
        self.rules.start.assert_not_called()
        self.launch.assert_not_called()

    def test_both_jobs_finish_independently(self):
        self.launch.return_value.poll.side_effect = [None, 0]
        self.job.start()
        self.job.start()
        self.rules.start.assert_called_once()
        self.launch.assert_called_once()
        args = self.launch.call_args.args[0]
        self.assertEqual(Path(args[-1]).name, "Update-Desktop.ps1")
        self.assertNotIn("RunAs", " ".join(args))
        self.job.poll()
        self.assertIsNotNone(self.job.process)
        self.rules.process = mock.Mock()
        self.job.poll()
        self.assertIsNotNone(self.job.process)
        self.rules.process = None
        self.rules.succeeded = False
        self.rules.message = "Update canceled"
        self.job.poll()
        self.assertIsNone(self.job.process)
        self.assertIn("Reopen", self.job.message)
        self.assertIn("canceled", self.job.message)
        self.assertFalse(self.job.succeeded)

    def test_app_results_do_not_hide_rules(self):
        for code, expected in ((10, "already current"), (11, "already running"),
                               (12, "declined"), (13, "Git"), (14, "shortcuts"),
                               (15, "history"), (16, "download failed"),
                               (17, "setup failed"), (18, "recovery"), (1, "failed")):
            self.launch.return_value.poll.return_value = code
            self.job.start()
            self.job.poll()
            self.assertIn(expected, self.job.message)
            self.assertIn("ET Open validated", self.job.message)
            self.assertEqual(self.job.succeeded, code == 10)

    def test_manual_or_unavailable_app(self):
        self.launch.side_effect = OSError()
        self.job.start()
        self.assertIn("unavailable", self.job.message)
        self.job.running = ""
        self.job.start()
        self.assertIn("manual", self.job.message)
        self.launch.assert_called_once()
        self.assertEqual(self.rules.start.call_count, 2)

    def test_missing_and_invalid_receipts_are_manual(self):
        # Use the original reader, without the fake installed revision in setUp.
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "desktop-revision.txt"
            self.assertEqual(self.read_revision(path), "")
            for value in (b"main", b"a" * 41, b"g" * 40, b"\xff", b""):
                path.write_bytes(value)
                self.assertEqual(self.read_revision(path), "")
            path.write_bytes(b"f" * 40 + b"\r\n")
            self.assertEqual(self.read_revision(path), "f" * 40)


class BootAlertTests(unittest.TestCase):
    def test_repeated_signature_and_stale_refresh(self):
        from megalodon_windows import protection
        monitor = protection.Protection()
        now = 1800000000
        alerts = [dict(sid=2001219, severity=2, time=now - i * 160) for i in range(20)]
        state = dict(timestamp=now, state="Monitoring", packets=100, alerts=55,
                     active=0, policy="Review", last=[], recent_alerts=alerts)
        with tempfile.TemporaryDirectory() as folder, \
                mock.patch.object(protection, "read_update", return_value=None), \
                mock.patch.object(protection, "BOOT_STATUS", Path(folder) / "status.json"), \
                mock.patch.object(protection.time, "time", return_value=now):
            protection.BOOT_STATUS.write_text(json.dumps(state), encoding="utf-8")
            monitor.read_boot()
            self.assertEqual(len(monitor.alert_details), 1)
            row, (sid, events) = next(iter(monitor.alert_details.items()))
            self.assertIn(row, monitor.boot_rows)
            self.assertIn("Potential SSH scan", row[3])
            self.assertEqual(sid, 2001219)
            self.assertEqual(events[-1][0] - events[0][0], 3040)
            self.assertEqual(protection.recurrence(events), (2,) * 10)
            self.assertIn("55 alerts", monitor.boot_rows[0][3])
            self.assertFalse(monitor.receipt_issue)
            self.assertNotIn("blocks", monitor.boot)
            state.update(blocks=0, dropped=True)
            state["recent_alerts"] = list(reversed(alerts))
            protection.BOOT_STATUS.write_text(json.dumps(state), encoding="utf-8")
            monitor.read_boot()
            self.assertTrue(monitor.receipt_issue)
            self.assertEqual(monitor.boot["blocks"], 0)
            self.assertNotIn("dropped", monitor.boot)
            self.assertEqual(len(monitor.alert_details), 1)
            state["recent_alerts"] = [dict(alerts[0], time=now + 1)]
            protection.BOOT_STATUS.write_text(json.dumps(state), encoding="utf-8")
            monitor.read_boot()
            self.assertTrue(monitor.receipt_issue)
            self.assertFalse(monitor.alert_details)
            state["timestamp"] -= 45
            protection.BOOT_STATUS.write_text(json.dumps(state), encoding="utf-8")
            monitor.read_boot()
            self.assertFalse(monitor.alert_details)
            self.assertNotIn(row, monitor.boot_rows)

    def test_window_validation_and_unknown_signatures(self):
        from megalodon_windows.protection import alert_title, recent_groups, recurrence
        item = dict(sid=7, severity=3, time=100)
        groups = recent_groups([item, dict(item, severity=1), dict(item, sid=8)], 100)
        self.assertEqual(groups[7], ((100, 1), (100, 3)))
        self.assertEqual(recurrence(groups[7]), (2,))
        self.assertEqual(recurrence(groups[8]), (1,))
        self.assertEqual(alert_title(7), "SID 7")
        for bad in (None, {}, [None], [item] * 21, [dict(item, time=101)],
                    [dict(item, sid=True)], [dict(item, severity=-1)], [dict(item, sid="7")]):
            with self.assertRaises(ValueError):
                recent_groups(bad, 100)

    def test_current_listener_is_separate_from_alerts(self):
        from megalodon_windows.protection import listener_context
        self.assertIn("unavailable", listener_context(None))
        self.assertIn("incomplete", listener_context(fixture(gaps=("TCPv6",))))
        self.assertIn("no listener", listener_context(fixture(count=1)))
        snapshot = fixture()
        snapshot.endpoints.append(Endpoint("TCPv4", "127.0.0.1", 22, "", 0, "Listening", 50))
        self.assertEqual(listener_context(snapshot), "TCP 22 · listener observed")

    def test_field_help_follows_mode(self):
        from megalodon_windows import ui
        with mock.patch.object(ui.messagebox, "showinfo") as show:
            for live, expected in ((False, "fictional"), (True, "temporary rule additions")):
                monitor = mock.Mock(live=live)
                ui.Monitor.show_help(monitor, None)
                self.assertIn(expected, show.call_args.args[1])
                self.assertIs(show.call_args.kwargs["parent"], monitor.win)
                self.assertEqual(monitor.method_calls, [])

    def test_alert_detail_window(self):
        from megalodon_windows import ui
        monitor = mock.Mock()
        monitor.px = int
        monitor.model.snap = fixture()
        events = ((1800000000, 2), (1800003025, 3))
        row = ("10:00:00", "×2", "Boot Suricata", "SID 2001219 · sev mixed", "—", "—")
        monitor.tab = "Protection"
        monitor.table.selection.return_value = ("chosen",)
        monitor.table.set.side_effect = lambda item, column: row[int(column)]
        monitor.defender.alert_details = {row: (2001219, events)}
        ui.Monitor.inspect(monitor, None)
        monitor.alert_window.assert_called_once_with(2001219, events)
        with mock.patch.object(ui, "tk") as widgets, mock.patch.object(ui, "ttk"):
            ui.Monitor.alert_window(monitor, 2001219, events)
            chart = widgets.Canvas.return_value
            chart.bind.call_args.args[1](mock.Mock(width=510, height=110))
            self.assertEqual(chart.create_rectangle.call_count, 10)
            self.assertEqual(widgets.Text.return_value.insert.call_count, 2)
            self.assertIn("50m 25s", str(widgets.Label.call_args_list))
            self.assertIn("no listener observed", str(widgets.Label.call_args_list))

    @unittest.skipUnless(GUI or (sys.platform == "win32" and os.getenv("GITHUB_ACTIONS") == "true"),
                         "real Tk requires --gui or hosted Windows")
    def test_retained_alerts_real_widgets(self):
        """Render only synthetic alert details. Never start the monitor or its timers."""
        from megalodon_windows import ui
        from megalodon_windows.protection import Protection

        for dpi in (96, 144):
            with self.subTest(dpi=dpi):
                root = ui.tk.Tk()
                try:
                    self.check_alert_scale(root, ui, Protection, dpi)
                finally:
                    root.destroy()

    def check_alert_scale(self, root, ui, Protection, dpi):
        root.tk.call("tk", "scaling", dpi / 72)
        root.geometry("260x100+0+0")
        errors = []
        root.report_callback_exception = lambda typ, val, tb: errors.append(typ.__name__)
        monitor = ui.Monitor.__new__(ui.Monitor)
        monitor.win, monitor.scale, monitor.tab = root, dpi / 96, "Protection"
        monitor.model = mock.Mock(snap=fixture())
        monitor.defender = Protection()
        monitor.table = ui.ttk.Treeview(root, columns=[str(i) for i in range(6)])
        monitor.table.pack()
        root.update()
        monitor.table.focus_set()
        root.update()
        events = tuple((1800000000 + 160 * i, 2) for i in range(20))
        row = ("10:00:00", "×20", "Boot Suricata", "SID 2001219 · Potential SSH scan · sev 2", "—", "—")
        monitor.defender.alert_details[row] = (2001219, events)
        monitor.table.selection_set(monitor.table.insert("", "end", values=row))
        with mock.patch.object(ui.messagebox, "showinfo") as fallback:
            monitor.inspect(None)
            fallback.assert_not_called()
        root.update()
        window, = [child for child in root.winfo_children() if isinstance(child, ui.tk.Toplevel)]
        self.assertIn("2001219", window.title())
        body, = window.winfo_children()
        widgets = body.winfo_children()
        chart, = [w for w in widgets if isinstance(w, ui.tk.Canvas)]
        log, = [w for w in widgets if isinstance(w, ui.tk.Text)]
        self.assertEqual(str(log["state"]), "disabled")
        self.assertEqual(log.get("1.0", "end").count("Severity 2"), 20)
        self.assertLess(log.yview()[1], 1.0)
        self.assertEqual(window.focus_lastfor(), log)
        self.assertGreaterEqual(chart.winfo_width(), monitor.px(500))
        for widget in widgets:
            if isinstance(widget, ui.tk.Label):
                self.assertLessEqual(widget.winfo_reqwidth(), widget.winfo_width())
        self.assertEqual(log.xview(), (0.0, 1.0))
        log.focus_force()
        root.update()
        for key in ("Next", "Prior", "End", "Home"):
            log.event_generate(f"<KeyPress-{key}>")
            root.update()
            if key in ("Next", "End"):
                self.assertGreater(log.yview()[0], 0.0)
            else:
                self.assertEqual(log.yview()[0], 0.0)

        def check_chart():
            self.assertFalse(errors)
            self.assertEqual(sum(chart.type(i) == "rectangle" for i in chart.find_all()), 10)
            self.assertEqual([chart.itemcget(i, "text") for i in chart.find_all()
                              if chart.type(i) == "text"], ["2"] * 10)

        check_chart()
        before = chart.winfo_width()
        window.geometry(f"{window.winfo_width() + 60}x{window.winfo_height()}")
        root.update()
        self.assertGreater(chart.winfo_width(), before)
        check_chart()
        for item in chart.find_all():
            if chart.type(item) == "text":
                left, top, right, bottom = chart.bbox(item)
                self.assertGreaterEqual(min(left, top), 0)
                self.assertLessEqual(right, chart.winfo_width())
                self.assertLessEqual(bottom, chart.winfo_height())
        log.event_generate("<KeyPress-Escape>")
        root.update()
        self.assertFalse(window.winfo_exists())
        self.assertEqual(root.focus_lastfor(), monitor.table)
        self.assertFalse(errors)


class EngineTests(unittest.TestCase):
    def test_decode_tables(self):
        v4, v6 = socket.inet_aton("192.0.2.4"), socket.inet_pton(socket.AF_INET6, "fe80::1")
        port, zone = b"\x01\xbb", b"\x00\x00\x00\x03"
        cases = [("TCPv4", (5, v4, port, v4, port, 123)), ("TCPv6", (v6, zone, port, v6, zone, port, 5, 123)),
                 ("UDPv4", (v4, port, 123)), ("UDPv6", (v6, zone, port, 123))]
        for kind, fields in cases:
            buf = struct.pack("<I", 1) + TABLES[kind][2].pack(*fields)
            item, = parse_table(kind, buf)
            self.assertEqual((item.pid, item.port), (123, 443))
            self.assertEqual(item.host, "fe80::1%3" if kind.endswith("6") else "192.0.2.4")
            self.assertEqual(item.peer_port, 443 if kind.startswith("TCP") else 0)
            with self.assertRaises(ValueError):
                parse_table(kind, buf[:-1])
        self.assertEqual(scope("::ffff:127.0.0.1"), "Loopback")

    def test_demo_uses_project(self):
        d = Demo()
        self.assertEqual((len(d.events), len(d.findings)), (149, 6))
        self.assertIn("BEACONING", {f[2] for f in d.findings})

    def test_desktop_only_interrupted_staging(self):
        """Rehearse a partial package copy without running setup or opening a window."""
        import megalodon
        import megalodon_windows

        # Use independent site-packages so a broken candidate cannot fall back
        # to the checkout or to the first environment via PYTHONPATH.
        def stage(folder, complete):
            venv.EnvBuilder(with_pip=False).create(folder)
            paths = sysconfig.get_paths(scheme="venv", vars={"base": str(folder), "platbase": str(folder)})
            python = Path(paths["scripts"]) / ("python.exe" if os.name == "nt" else "python")
            packages = Path(paths["purelib"])
            self.assertTrue(packages.is_relative_to(folder))
            for module in (megalodon, megalodon_windows):
                if module is megalodon_windows and not complete:
                    break
                shutil.copytree(Path(module.__file__).parent, packages / module.__name__,
                                ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
            return python

        # Exercise the real default entry point with a window substitute.
        # Do not start Live, inspection, protection or any external tools.
        probe = """
import sys
from types import ModuleType
from megalodon_windows.engine import Demo
from megalodon_windows.__main__ import main

calls = []
window = ModuleType("megalodon_windows.window")
window.WindowUnavailable = RuntimeError
window.run = lambda live, inspect: calls.append((live, inspect))
sys.modules[window.__name__] = window
demo = Demo()
if main() != 0 or calls != [(False, False)]:
    raise RuntimeError("Unexpected desktop launch mode")
print(len(demo.events), len(demo.findings))
"""

        def launch(python):
            return subprocess.run([str(python), "-I", "-B", "-c", probe],
                                  cwd=directory, capture_output=True, text=True, timeout=30)

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            previous = stage(root / "previous copy", True)
            first = launch(previous)
            self.assertEqual(first.returncode, 0, first.stderr)
            self.assertEqual(first.stdout.strip(), "149 6")
            candidate = stage(root / "partial copy", False)
            failed = launch(candidate)
            self.assertNotEqual(failed.returncode, 0)
            self.assertIn("No module named 'megalodon_windows'", failed.stderr)
            reopened = launch(previous)
            self.assertEqual(reopened.returncode, 0, reopened.stderr)
            self.assertEqual(reopened.stdout, first.stdout)

    def test_rates_and_gaps(self):
        source = Simulated()
        m = Live(source)
        for now, value in [(10, (None, None)), (12, (150, 5)), (40, (None, None))]:
            m.sample(lambda: now)
            self.assertEqual(m.history[1][-1], value)
            self.assertEqual(m.chosen, 1)
        self.assertEqual(m.counts, (1, 1, 1))
        self.assertEqual(len(m.rows("Review")), 1)
        source.calls = 0
        m.sample(lambda: 42)
        self.assertEqual(m.history[1][-1], (None, None))
        source.sample = lambda: fixture(0, ("TCPv4","UDPv6"))
        m.sample(lambda: 44)
        self.assertEqual(m.counts, (None, None, None))
        self.assertIsNone(m.review.previous)

    def test_peer_classification_and_counts_are_per_reading(self):
        from megalodon_windows import engine

        snap = Snapshot([], {1: "one.exe", 2: "two.exe"}, [])
        live = Live(mock.Mock(sample=lambda: snap))
        live.sample(lambda: 10)
        snap.endpoints = [
            Endpoint("TCPv6", "::1", 4100 + i, "::ffff:127.0.0.1", 443, "Established", 1)
            for i in range(100)]
        snap.endpoints += [Endpoint("TCPv4", "192.0.2.1", 4200 + i, "198.51.100.1", 443,
                                    "Established", 1 + i % 2) for i in range(100)]
        with mock.patch.object(engine, "peer_ip", wraps=engine.peer_ip) as parse:
            live.sample(lambda: 12)
            self.assertEqual(parse.call_count, 2)
            self.assertEqual(live.counts, (200, 0, 0))
            self.assertEqual([r[3] for r in live.review.items], ["two.exe", "one.exe"])
            snap.programs[1] = "new.exe"
            snap.gaps = ("UDPv6",)
            live.sample(lambda: 14)
            self.assertEqual(parse.call_count, 4)
            self.assertEqual(live.counts, (200, 0, None))
            self.assertEqual(live.review.items[0][3], "new.exe")
        snap.gaps = ("TCPv4",)
        live.sample(lambda: 16)
        self.assertEqual(live.counts, (None, None, 0))
        self.assertIsNone(live.review.previous)

    def test_peer_limit_never_limits_review_or_counts(self):
        snap = Snapshot([], {1: "late.exe"}, [])
        live = Live(mock.Mock(sample=lambda: snap))
        live.sample(lambda: 10)
        snap.endpoints = [Endpoint("TCPv4", "127.0.0.1", 4500, f"127.0.{i // 256}.{i % 256}",
                                   443, "Established", 1) for i in range(4100)]
        snap.endpoints.append(Endpoint("TCPv4", "192.0.2.1", 4501, "198.51.100.5", 443, "Established", 1))
        live.sample(lambda: 12)
        self.assertEqual(live.counts, (4101, 0, 0))
        self.assertEqual(live.review.items[0][3], "late.exe")

    def test_listener_rules(self):
        r = Review()
        r.update(fixture(), "a")
        r.update(fixture(1), "b")
        wide = fixture(1)
        wide.endpoints[-1] = Endpoint("TCPv6", "::", 5005, "", 0, "Listening", 50)
        r.update(wide, "c")
        self.assertEqual([i[2] for i in r.items], ["Wider bind", "New TCP listener"])
        wide.programs[50] = "other.exe"
        r.update(wide, "d")
        self.assertIn("Listener app changed", [i[2] for i in r.items])
        r.update(fixture(0, ("TCPv6",)), "e")
        n = len(r.items)
        r.update(fixture(1), "f")
        self.assertEqual(len(r.items), n)

    def test_invalid_count_rows_fail_without_partial_results(self):
        with tempfile.TemporaryDirectory() as directory:
            db = Totals(Path(directory) / "counts.sqlite3")
            try:
                db.record(60, (0, None, 131072))
                for value in (b"bad", "bad", -1, 1.5, 131073):
                    db.con.execute("INSERT OR REPLACE INTO totals VALUES (30, 0, ?, NULL)", (value,))
                    with self.assertRaises(ValueError):
                        db.rows()
                db.con.rollback()
                self.assertEqual(db.rows(), [(60, 0, None, 131072)])
            finally:
                db.close()

    def test_totals_only_and_expiry(self):
        with tempfile.TemporaryDirectory() as directory:
            db = Totals(Path(directory) / "counts.sqlite3")
            try:
                db.record(0, (1, 2, 3))
                db.record(1, (4, 5, 6))
                self.assertEqual(db.rows(), [(0, 1, 2, 3)])
                db.record(86401, (None, None, 5))
                self.assertEqual(db.rows(), [(86401, None, None, 5)])
            finally:
                db.close()

    @unittest.skipUnless(NATIVE, "native host observation disabled")
    def test_native(self):
        # A controlled, local-only pair validates both ports and ownership.
        source = WindowsSource()
        with socket.socket() as listener, socket.socket(type=socket.SOCK_DGRAM) as udp:
            udp.bind(("127.0.0.1", 0))
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            with socket.create_connection(listener.getsockname(), timeout=2) as client:
                conn, _ = listener.accept()
                with conn:
                    snap = source.sample()
                    self.assertFalse(snap.gaps)
                    own = {(e.port, e.state, e.peer_port) for e in snap.endpoints if e.pid == os.getpid()}
                    port = listener.getsockname()[1]
                    self.assertTrue((port, "Listening", 0) in own)
                    self.assertTrue((client.getsockname()[1], "Established", port) in own)
                    self.assertTrue((udp.getsockname()[1], "Bound", 0) in own)
                    self.assertTrue(snap.programs.get(os.getpid()))
                    self.assertTrue(len(snap.adapters) > 0)
                    print("Windows native loopback checks passed. Adapter count", len(snap.adapters))

    @unittest.skipUnless(GUI, "UI checks disabled")
    def test_update_button(self):
        from megalodon_windows import protection
        from megalodon_windows import updates
        self.enterContext(mock.patch.object(updates, "revision", return_value=""))
        from megalodon_windows.ui import Monitor, tk
        with tempfile.TemporaryDirectory() as directory, \
                mock.patch.object(protection.Protection, "poll"), \
                mock.patch.object(protection.Protection, "read_boot") as refresh_rows, \
                mock.patch.object(protection, "REFRESH_SCRIPT", Path(__file__)), \
                mock.patch.object(protection, "read_update") as status, \
                mock.patch.object(protection.subprocess, "Popen") as launch:
            win = tk.Tk()
            win.withdraw()
            app = Monitor(win, Path(directory), factory=lambda: Live(Simulated()))
            errors = []
            win.report_callback_exception = lambda typ, val, tb: errors.append(typ.__name__)
            try:
                self.assertFalse(app.update_btn.winfo_manager())
                with mock.patch("megalodon_windows.ui.messagebox.showinfo") as show:
                    app.build_btn.invoke()
                    self.assertIn("unknown", show.call_args.args[1])
                app.update_btn.invoke()
                app.live_btn.invoke()
                self.assertFalse(app.update_btn.winfo_manager())
                app.update_btn.invoke()
                launch.assert_not_called()
                app.buttons["Protection"].invoke()
                self.assertEqual(app.update_btn.winfo_manager(), "pack")
                self.assertEqual(app.update_btn["text"], "Update Now")
                launch.return_value.poll.side_effect = [None, 0, 1223]
                status.side_effect = [{}, dict(result="Validated", checkedUtc="2026-12-22T11:00:00Z",
                                               rules=12345, indicators=3, changed=False), {}]
                app.update_btn.invoke()
                self.assertEqual(app.update_btn["state"], "disabled")
                self.assertTrue(app.update_timer)
                app.update_btn.invoke()
                launch.assert_called_once()
                app.buttons["Connections"].invoke()
                self.assertFalse(app.update_btn.winfo_manager())
                app.pause_btn.invoke()
                win.after(750, win.quit)
                win.mainloop()
                self.assertIsNone(app.update_timer)
                refresh_rows.assert_called_once()
                app.buttons["Protection"].invoke()
                self.assertEqual(app.update_btn["state"], "normal")
                self.assertIn("already current", app.hint["text"])
                app.update_btn.invoke()
                self.assertIn("canceled", app.hint["text"])
                self.assertEqual(app.update_btn["state"], "normal")
                # An installed Git build starts a distinct ordinary-user process.
                app.rule_update.running = "b" * 40
                status.side_effect = [{}, dict(result="Validated", checkedUtc="2026-12-22T12:00:00Z",
                                               rules=12345, indicators=3, changed=False)]
                rules, desktop = mock.Mock(), mock.Mock()
                rules.poll.return_value = 0
                desktop.poll.side_effect = [None, 0]
                launch.side_effect = [rules, desktop]
                app.update_btn.invoke()
                self.assertEqual(app.update_btn["state"], "disabled")
                win.after(750, win.quit)
                win.mainloop()
                self.assertEqual(app.update_btn["state"], "normal")
                self.assertIn("Reopen from Start", app.hint["text"])
                self.assertIn("ET Open already current", app.hint["text"])
                app.demo_btn.invoke()
                self.assertFalse(app.update_btn.winfo_manager())
                self.assertFalse(errors)
            finally:
                app.close()

    @unittest.skipUnless(GUI or (sys.platform == "win32" and os.getenv("GITHUB_ACTIONS") == "true"),
                         "Windows layout checks disabled")
    def test_dashboard_layout(self):
        from megalodon_windows import ui
        with tempfile.TemporaryDirectory() as directory, \
                mock.patch.object(ui.Protection, "poll"), mock.patch.object(ui.Inspector, "poll"):
            for scale in (1, 1.5):
                with self.subTest(scale=scale):
                    win = ui.tk.Tk()
                    win.attributes("-alpha", 0)
                    win.tk.call("tk", "scaling", scale * 96 / 72)
                    app = ui.Monitor(win, Path(directory), factory=lambda: Live(Simulated()))
                    errors = []
                    win.report_callback_exception = lambda typ, val, tb: errors.append(val)
                    try:
                        for width, height in ((1160, 780), (880, 580)):
                            # Hosted screens can be smaller than the scaled layout under test,
                            # and Tk caps a window at the screen size unless told otherwise.
                            win.maxsize(app.px(width), app.px(height))
                            win.geometry(f"{app.px(width)}x{app.px(height)}")
                            win.update()
                            self.assertEqual((win.winfo_width(), win.winfo_height()), (app.px(width), app.px(height)),
                                             f"screen {win.winfo_screenwidth()}x{win.winfo_screenheight()}")
                            for live in (True, False):
                                app.switch(live)
                                for tab, button in app.buttons.items():
                                    button.invoke()
                                    win.update()
                                    self.assertFalse(errors)
                                    self.assertEqual(app.section["text"], tab)
                                    self.assertEqual(button.master["bg"], ui.SEA)
                                    text_width = win.tk.call("font", "measure", button["font"], button["text"])
                                    self.assertGreaterEqual(button.winfo_width(), text_width + 4)
                                    self.assertGreaterEqual(app.table.winfo_height(), app.px(72))
                                    self.assertEqual(app.rx_key.winfo_ismapped(), live)
                                    self.assertEqual(app.update_btn.winfo_ismapped(), tab == "Protection")
                    finally:
                        app.close()

    @unittest.skipUnless(GUI, "UI checks disabled")
    def test_ui(self):
        from megalodon_windows.ui import Monitor, tk
        with tempfile.TemporaryDirectory() as directory:
            win = tk.Tk()
            win.withdraw()
            errors = []
            source = Simulated()
            app = Monitor(win, Path(directory), factory=lambda: Live(source))
            win.report_callback_exception = lambda typ, val, tb: errors.append(typ.__name__)
            try:
                self.assertEqual(source.calls, 0)
                self.assertEqual(len(app.table.get_children()), 6)
                app.live_btn.invoke()
                self.assertEqual(source.calls, 1)
                self.assertTrue(app.timer)
                app.pause_btn.invoke()
                self.assertIsNone(app.timer)
                app.tick()
                self.assertEqual(source.calls, 1)
                app.pause_btn.invoke()
                self.assertEqual(source.calls, 2)
                app.adapter.current(1)
                app.select_adapter(None)
                self.assertEqual(app.model.chosen, 2)
                app.keep.invoke()
                for tab in app.buttons:
                    app.show_tab(tab)
                    app.order(0)
                    app.query.set("absent")
                    self.assertFalse(app.table.get_children())
                    app.query.set("")
                self.assertEqual(len(app.table.get_children()), 1)
                app.demo_btn.invoke()
                self.assertIsNone(app.timer)
                self.assertIsNone(app.db)
                self.assertEqual(len(app.table.get_children()), 6)
                self.assertEqual(source.calls, 2)
                self.assertFalse(errors, errors)
            finally:
                app.close()

    @unittest.skipUnless(GUI and NATIVE, "desktop and host observation disabled")
    def test_live_switch(self):
        from megalodon_windows.ui import Monitor, tk
        with tempfile.TemporaryDirectory() as directory:
            win = tk.Tk()
            win.withdraw()
            app = Monitor(win, Path(directory))
            errors = []
            win.report_callback_exception = lambda typ, val, tb: errors.append(typ.__name__)
            try:
                app.live_btn.invoke()
                win.after(2600, win.quit)
                win.mainloop()
                self.assertFalse(errors)
                self.assertTrue(isinstance(app.model, Live))
                self.assertFalse(app.model.snap.gaps)
                self.assertTrue(len(app.series) >= 2 and all(x is not None for x in app.series[-1]))
                self.assertTrue(app.model.snap.programs)
                for tab in ("Connections", "UDP", "Listeners", "Review"):
                    app.show_tab(tab)
                    self.assertEqual(len(app.table.get_children()), min(len(app.model.rows(tab)), 1000))
                app.demo_btn.invoke()
                self.assertIsNone(app.timer)
                self.assertIsInstance(app.model, Demo)
                self.assertEqual(app.adapter.get(), "")
                self.assertEqual(len(app.table.get_children()), 6)
                self.assertFalse(errors)
                self.assertEqual(list(Path(directory).iterdir()), [])
            finally:
                app.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
