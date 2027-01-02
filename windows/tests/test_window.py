"""The desktop window: its local server, buttons, map file and app list. Synthetic readings only."""
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import ssl
import struct
from subprocess import TimeoutExpired
import sys
import tempfile
from threading import Thread
import time
import unittest
from unittest import mock
from urllib.error import URLError

if "--installed" in sys.argv:
    sys.argv.remove("--installed")
else:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
NATIVE = "--native" in sys.argv
OFFLINE_EDGE = "--offline-edge" in sys.argv
OFFLINE_CHROME = "--offline-chrome" in sys.argv
if OFFLINE_CHROME:
    sys.argv.remove("--offline-chrome")
if OFFLINE_EDGE:
    sys.argv.remove("--offline-edge")
if NATIVE:
    sys.argv.remove("--native")
SHOTS = next((arg.partition("=")[2] for arg in sys.argv if arg.startswith("--shots=")), "")
sys.argv[:] = [arg for arg in sys.argv if not arg.startswith("--shots=")]
from megalodon import advisor
from megalodon_windows import apps, feeds, guardian, leftovers, server, service, startup, theft_logs, updates, window
from megalodon_windows.engine import Live
from megalodon_windows.maps import Database, MapLocations
from megalodon_windows.native import Adapter, Endpoint, Snapshot

PAGE = Path(server.__file__).with_name("web")


class Source:
    """Three readings: traffic grows, then a new app starts listening."""
    def __init__(self):
        self.calls = 0

    def sample(self):
        self.calls += 1
        rows = [Endpoint("TCPv4", "192.0.2.10", 50000, "198.51.100.5", 443, "Established", 50),
                Endpoint("TCPv4", "127.0.0.1", 50001, "127.0.0.1", 9000, "Established", 50),
                Endpoint("TCPv4", "192.0.2.10", 50002, "198.51.100.6", 443, "Time wait", 0),
                Endpoint("UDPv4", "0.0.0.0", 5353, "", 0, "Bound", 51)]
        if self.calls > 2:
            rows.append(Endpoint("TCPv4", "0.0.0.0", 8080, "", 0, "Listening", 50))
        return Snapshot(rows, {50: "<b>sample.exe", 51: "names.exe"},
                        [Adapter(1, "Ethernet", self.calls * 1000, self.calls * 100, True),
                         Adapter(2, "Wi-Fi", 0, 0, True)], ())


class Quiet:
    """Stands in for Suricata and Defender. It never starts a program."""
    def __init__(self):
        self.process, self.status, self.rows, self.boot_rows = None, "Inspection off", [], []
        self.alert_details, self.boot, self.update, self.defender = {}, None, None, None
        self.events = mock.Mock(packets=None, alerts=0, drops=None, rows=[])

    def poll(self, *_):
        pass

    def read_boot(self):
        pass

    def start(self, _):
        self.process, self.status = object(), "Starting"

    def stop(self, reason="Inspection off"):
        self.process, self.status = None, reason

    close = stop


def no_network(*_, **__):
    raise AssertionError("A test reached for the internet")


def desktop(folder, live=True):
    quiet_apps = mock.Mock(rows=[], checked=None)
    quiet_apps.open.return_value = "Opening."
    updates = mock.Mock(process=None, message="", succeeded=False, running="a" * 40, result="", offer="")
    return service.Desktop(Path(folder), live=live, factory=lambda: Live(Source()), sensor=Quiet,
                           defender=Quiet, apps=quiet_apps, updates=updates,
                           feeds=feeds.Feeds(Path(folder) / "feeds", downloader=no_network),
                           guardian=advice(folder))


def advice(folder, **options):
    """A guardian that asks a port where nothing listens, with decoys in a folder of its own."""
    home = Path(folder) / "home"
    home.mkdir(exist_ok=True)
    return guardian.Guardian(Path(folder), port=1, **{"traps": guardian.Traps(Path(folder) / "decoys.json", home=home),
                                                      **options})


class EndpointRowsTests(unittest.TestCase):
    def test_local_scope_is_shared_only_within_one_reading(self):
        endpoints = [Endpoint("UDPv4", "0.0.0.0", 5000 + i, "", 0, "Bound", i % 2)
                     for i in range(100)]
        endpoints.append(Endpoint("TCPv4", "0.0.0.0", 5000, "", 0, "Listening", 1))
        snap = Snapshot(endpoints, {1: "one.exe"}, [])
        with mock.patch.object(service, "scope", wraps=service.scope) as classify:
            rows = service.endpoint_rows(snap, no_network)
            self.assertEqual(classify.call_count, 1)
            snap.programs[1] = "two.exe"
            updated = service.endpoint_rows(snap, no_network)
            self.assertEqual(classify.call_count, 2)
        self.assertEqual(rows["listeners"][0]["app"], "one.exe")
        self.assertEqual(updated["listeners"][0]["app"], "two.exe")
        self.assertEqual({(row["port"], row["pid"], row["scope"]) for row in rows["udp"]},
                         {(5000 + i, i % 2, "All addresses") for i in range(100)})

    def test_local_scope_limit_does_not_discard_bindings(self):
        endpoints = [Endpoint("UDPv6", f"2001:db8::{i:x}", 1234, "", 0, "Bound", 1)
                     for i in range(1, 66)]
        with mock.patch.object(service, "scope", wraps=service.scope) as classify:
            rows = service.endpoint_rows(Snapshot(endpoints * 2, {}, []), no_network)
            self.assertEqual(classify.call_count, 66)
        self.assertEqual(len(rows["udp"]), 130)
        self.assertEqual(len({r["local"] for r in rows["udp"]}), 65)

    def test_repeated_ssh_rows_keep_distinct_ports_owners_and_states(self):
        remote = "::ffff:192.0.2.12"
        snap = Snapshot([
            Endpoint("TCPv6", "::1", 51001, remote, 22, "SYN sent", 1),
            Endpoint("TCPv6", "::1", 51002, remote, 22, "Established", 2),
            Endpoint("TCPv6", "::1", 51003, "fe80::2%4", 22, "SYN sent", 1),
            Endpoint("TCPv6", "::", 22, "", 0, "Listening", 1),
            Endpoint("UDPv4", "127.0.0.1", 53, "", 0, "Bound", 2),
        ], {1: "one.exe", 2: "two.exe"}, [])
        with mock.patch.object(service, "peer_ip", wraps=service.peer_ip) as parse:
            rows = service.endpoint_rows(snap, no_network)
            self.assertEqual(parse.call_count, 2)
            snap.programs[1] = "new.exe"
            newer = service.endpoint_rows(snap, no_network)
            self.assertEqual(parse.call_count, 4)
        self.assertEqual(rows["listeners"][0]["scope"], "All addresses")
        self.assertEqual(rows["udp"][0]["scope"], "Loopback")
        first = {r["port"]: r for r in rows["connections"]}
        self.assertEqual(first[51001]["app"], "one.exe")
        self.assertEqual(first[51001]["host"], "192.0.2.12")
        self.assertEqual(first[51001]["remote"], "[::ffff:192.0.2.12]:22")
        self.assertEqual(first[51001]["state"], "SYN sent")
        self.assertEqual(first[51002]["state"], "Established")
        self.assertEqual(first[51002]["app"], "two.exe")
        self.assertEqual(first[51003]["host"], "fe80::2")
        self.assertEqual(first[51003]["scope"], "Link local")
        self.assertEqual(newer["listeners"][0]["app"], "new.exe")

    def test_exceeding_peer_cache_preserves_truncation_and_every_admitted_endpoint(self):
        endpoints = [Endpoint("TCPv6", "::1", 12000 + i, f"2001:db8::{i:x}", 22, "SYN sent", 1)
                     for i in range(service.MAX_ROWS + 1)]
        rows = service.endpoint_rows(Snapshot(endpoints, {}, []), no_network)
        self.assertEqual(len(rows["connections"]), service.MAX_ROWS)
        self.assertEqual({(r["port"], r["host"]) for r in rows["connections"]},
                         {(ep.port, str(service.peer_ip(ep.remote))) for ep in endpoints[:-1]})


class ProfileTests(unittest.TestCase):
    def test_owned_counters_and_replacement(self):
        from megalodon_windows import resources

        profile = resources.ProcessProfile()
        child = mock.Mock(_handle=42)
        readings = [(1, 200, 300), (2, 50, 75), (2, 210, 320), (4, 60, 85),
                    (3, 220, 310), (5, 70, 95)]
        with mock.patch.object(resources, "process_counters", side_effect=readings) as read, \
                mock.patch.object(resources.time, "monotonic", side_effect=[1, 1, 3, 3, 5, 5]), \
                mock.patch.object(resources.os, "cpu_count", return_value=4):
            first = profile.sample(child)
            self.assertIsNone(first["desktop"]["cpu"])
            self.assertEqual(first["inspection"]["resident"], 50)
            second = profile.sample(child)
            self.assertEqual(second["desktop"], dict(cpu=12.5, cores=0.5, resident=210, private=320))
            self.assertEqual(second["inspection"]["cpu"], 25)
            self.assertIsNone(profile.sample(mock.Mock(_handle=42))["inspection"]["cpu"])
            self.assertEqual(read.call_args_list, [mock.call(-1), mock.call(42)] * 3)

    def test_failure_is_local_and_resets_baseline(self):
        from megalodon_windows import resources

        profile = resources.ProcessProfile()
        with mock.patch.object(resources, "process_counters",
                               side_effect=[(1, 2, 3), OSError(), (2, None, None)]):
            profile.sample(None)
            self.assertEqual(profile.sample(None), {"desktop": None})
            self.assertIsNone(profile.sample(None)["desktop"]["cpu"])

    @unittest.skipUnless(sys.platform == "win32", "Windows process counters")
    def test_native_self_only(self):
        rows = service.ProcessProfile().sample(None)
        self.assertEqual(set(rows), {"desktop"})
        self.assertGreater(rows["desktop"]["resident"], 0)
        self.assertGreater(rows["desktop"]["private"], 0)


class ServerTests(unittest.TestCase):
    def setUp(self):
        self.folder = self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(mock.patch.object(service, "INTERVAL", 0.05))
        self.enterContext(mock.patch.object(service, "firewall_profiles", return_value={"Public": True}))
        self.desktop = desktop(self.folder)
        self.server = server.Server(self.desktop, Path(self.folder) / "none.ico", "this build")
        self.desktop.start()
        Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.addCleanup(self.desktop.stop)

    def ask(self, method, path, body=None, *, cookie=True, **headers):
        connection = HTTPConnection("127.0.0.1", self.server.server_port, timeout=10)
        self.addCleanup(connection.close)
        if cookie:
            headers.setdefault("Cookie", f"{self.server.cookie}={self.server.key}")
        headers = {name.replace("_", "-"): value for name, value in headers.items()}
        connection.request(method, path, body=json.dumps(body) if body is not None else None, headers=headers)
        reply = connection.getresponse()
        return reply.status, reply.read(), reply.headers

    def press(self, name, value=None):
        status, body, _ = self.ask("POST", "/act", {"do": name, "with": value}, X_Megalodon_Action="1")
        return status, json.loads(body)

    def reading(self, wanted=lambda state: True):
        deadline, seen = time.monotonic() + 10, -1
        while time.monotonic() < deadline:
            seen, text = self.desktop.wait(seen, 1)
            state = json.loads(text)
            if "mode" in state and wanted(state):
                return state
        self.fail("The expected reading did not arrive")

    def test_only_this_window_gets_in(self):
        for path in ("/", "/app.js", "/stream", "/lookup?q=443", "/alive", "/open?key=wrong"):
            self.assertEqual(self.ask("GET", path, cookie=False)[0], 403, path)
        self.assertEqual(self.ask("GET", "/", Host="attacker.example")[0], 403)
        self.assertEqual(self.ask("GET", "/open?key=" + self.server.key, cookie=False, Host="attacker.example")[0], 403)
        status, _, headers = self.ask("GET", "/open?key=" + self.server.key, cookie=False)
        self.assertEqual((status, headers["Location"]), (303, "/"))
        self.assertIn("HttpOnly; SameSite=Strict", headers["Set-Cookie"])
        self.assertEqual(self.server.server_address[0], "127.0.0.1")
        for path in ("/../service.py", "/web/app.js", "/session.json"):
            self.assertEqual(self.ask("GET", path)[0], 404)

    def test_world_map_is_served_only_to_this_window(self):
        for path in ("/feeds", "/api/incidents", "/incident-map", "/assets/address-map/incident-viewer.mjs"):
            self.assertEqual(self.ask("GET", path, cookie=False, X_Megalodon_Check="1")[0], 403, path)
            self.assertEqual(self.ask("GET", path, X_Megalodon_Check="1")[0], 200, path)
        self.assertEqual(self.ask("GET", "/api/incidents")[0], 404)
        self.assertEqual(self.ask("GET", "/assets/address-map/../manifest.json")[0], 404)
        policy = self.ask("GET", "/incident-map")[2]
        self.assertIn("frame-ancestors 'self'", policy["Content-Security-Policy"])
        self.assertIn("frame-ancestors 'none'", self.ask("GET", "/")[2]["Content-Security-Policy"])
        token = json.loads(self.ask("GET", "/api/incidents", X_Megalodon_Check="1")[1])["token"]
        body = {"action": "configure", "every": 86400}
        for headers in ({}, {"X_Megalodon_Action": "1"}, {"X_Megalodon_Intelligence_Token": "0" * 32},
                        {"X_Megalodon_Intelligence_Token": token, "Origin": "https://attacker.example"}):
            self.assertEqual(self.ask("POST", "/api/incidents", body, **headers)[0], 403)
        status, reply, _ = self.ask("POST", "/api/incidents", body, X_Megalodon_Intelligence_Token=token)
        self.assertEqual((status, json.loads(reply)["every"]), (200, 86400))
        self.assertEqual(self.ask("POST", "/api/incidents", {"action": "x"}, X_Megalodon_Intelligence_Token=token)[0], 422)
        self.assertEqual(len(json.loads(self.ask("GET", "/feeds")[1])["sites"]), len(feeds.INTEL_SOURCES))

    def test_buttons_need_the_page(self):
        body = {"do": "pause"}
        self.assertEqual(self.ask("POST", "/act", body)[0], 403)
        self.assertEqual(self.ask("POST", "/act", body, cookie=False, X_Megalodon_Action="1")[0], 403)
        self.assertEqual(self.ask("POST", "/act", body, X_Megalodon_Action="1", Origin="https://attacker.example")[0], 403)
        self.assertEqual(self.ask("POST", "/act", {"do": "x" * 2000}, X_Megalodon_Action="1")[0], 403)
        for wrong in ([], {}, {"do": 1}, {"do": "adapter", "with": 5}, {"do": "adapter", "with": "x" * 65}):
            self.assertEqual(self.ask("POST", "/act", wrong, X_Megalodon_Action="1")[0], 400, wrong)
        for name, value in (("missing", None), ("adapter", "99"), ("adapter", None), ("save", "yes")):
            self.reading(lambda s: "rows" in s)
            self.assertEqual(self.press(name, value)[0], 409, name)

    def test_process_panel_defers_hidden_updates_and_invalidates_stale_readings(self):
        import shutil
        import subprocess

        node = shutil.which("node")
        if not node:
            self.skipTest("Node needed for isolated DOM fixture")
        source = (PAGE / "app.js").read_text(encoding="utf-8")
        panel = source[source.index("  function drawProcessUsage()"):source.index("  function drawHud()")]
        fixture = """
const assert = require('node:assert/strict');
let lost = false, updates = 0, output, toggle;
const state = {processes:{desktop:{cpu:1}}};
const profile = {open:false, addEventListener:(_,f)=>{toggle=f}};
const el = ()=>profile, live = ()=>true, h = (...a)=>a, size = x=>x;
function part(id,key,build) { updates++; output = JSON.stringify(build()); }
"""
        checks = """
for (let i=0; i<60; i++) {state.processes.desktop.cpu=i; drawProcessUsage();}
assert.equal(updates,0);
profile.open=true; toggle(); assert.match(output,/59% CPU/);
lost=true; drawProcessUsage(); assert.doesNotMatch(output,/59% CPU/);
lost=false; state.error='failed'; drawProcessUsage(); assert.match(output,/unavailable/);
state.error=null; state.paused=true; drawProcessUsage(); assert.match(output,/paused/);
state.paused=false; drawProcessUsage(); assert.match(output,/59% CPU/);
"""
        subprocess.run([node, "-"], input=fixture + panel + checks, text=True, check=True, timeout=10)

    def test_page_has_no_inline_code_and_every_part(self):
        status, body, headers = self.ask("GET", "/")
        self.assertEqual(status, 200)
        text = body.decode()
        self.assertIn('id="horizon"', text)
        self.assertNotIn("<!--HORIZON-->", text)
        self.assertNotIn("unsafe", headers["Content-Security-Policy"])
        script = self.ask("GET", "/app.js")[1].decode()
        own = (PAGE / "app.js").read_text(encoding="utf-8")
        for unsafe in ("innerHTML", "insertAdjacentHTML", "eval(", "document.write"):
            self.assertNotIn(unsafe, own)
        self.assertIn("function createHorizon(", script)
        self.assertGreater(len(self.ask("GET", "/earth.jpg")[1]), 10000)
        self.assertIn(b".w-shell", self.ask("GET", "/app.css")[1])

    def test_readings_and_buttons(self):
        state = self.reading(lambda s: s.get("review") and len(s["rates"]) > 3)
        self.assertEqual(state["counts"], dict(established=2, listening=1, udp=1))
        self.assertEqual({k: len(v) for k, v in state["rows"].items()}, dict(connections=3, listeners=1, udp=1))
        first = state["rows"]["connections"][0]
        self.assertEqual((first["app"], first["pid"], first["host"], first["peer_port"]),
                         ("<b>sample.exe", 50, "198.51.100.5", 443))
        self.assertGreater(state["rates"][-1][0], state["rates"][-1][1])
        self.assertIn("New TCP listener", {r[2] for r in state["review"]})
        self.assertEqual(self.press("adapter", "2")[0], 200)
        self.assertEqual(self.reading()["chosen"], "2")
        self.assertEqual(self.press("inspect")[0], 200)
        self.assertTrue(self.reading()["inspect"]["active"])
        self.assertEqual(self.press("adapter", "1")[0], 409)
        self.press("pause")
        paused = self.reading(lambda s: s["paused"])
        self.assertFalse(paused["inspect"]["active"])
        time.sleep(0.2)
        self.assertEqual(self.reading()["at"], paused["at"])
        self.press("resume")
        self.assertFalse(self.reading()["paused"])
        self.press("update")
        self.desktop.updates.start.assert_called_once()
        with mock.patch.object(service.os, "startfile", create=True) as opened:
            self.assertEqual(self.press("reopen")[0], 409)
            opened.assert_not_called()
            self.desktop.updates.result = "App updated. Reopen from Start"
            self.assertTrue(self.reading(lambda s: s["update"]["reopen"]))
            self.assertEqual(self.press("reopen")[0], 200)
            opened.assert_called_once_with(service.START_LINK)

    def test_a_button_answers_after_the_window_shows_it(self):
        self.reading(lambda s: "rows" in s)
        publish = self.desktop.publish

        def slowly():
            time.sleep(0.1)
            publish()
        with mock.patch.object(self.desktop, "publish", slowly):
            for name, paused in (("pause", True), ("resume", False)):
                self.assertEqual(self.press(name)[0], 200)
                self.assertEqual(json.loads(self.desktop.text)["paused"], paused, name)

    def test_demo_and_live_stay_apart(self):
        live = self.reading(lambda s: "rows" in s)
        self.assertEqual(live["startup_revision"], "a" * 40)
        self.assertEqual(live["build"], "a" * 8)
        self.press("demo")
        state = self.reading(lambda s: s["mode"] == "demo")
        self.assertEqual(state["startup_revision"], live["startup_revision"])
        self.assertEqual((len(state["demo"]["events"]), len(state["demo"]["findings"])), (149, 6))
        for name in ("rows", "protection", "review", "history", "adapters"):
            self.assertNotIn(name, state)
        for name in ("pause", "inspect", "save"):
            self.assertEqual(self.press(name, True if name == "save" else None)[0], 409)
        self.press("live")
        self.assertNotIn("demo", self.reading(lambda s: s["mode"] == "live"))

    def test_guardian_advises_in_demo_and_live(self):
        live = self.reading(lambda s: s.get("review") and s["guardian"]["advice"]["findings"])["guardian"]
        self.assertIn("NEW_LISTENER", [f["rule"] for f in live["advice"]["findings"]])
        self.assertNotIn("sample.exe", json.dumps(live))
        self.assertEqual((live["model"], live["traps"]["on"]), ("", False))
        self.assertEqual(self.press("guardian-ask")[0], 409)
        self.assertEqual(self.press("guardian-model", "made-up")[0], 409)
        self.assertEqual(self.press("guardian-anything")[0], 409)
        self.assertEqual(self.press("traps-on")[0], 200)
        self.assertEqual(self.reading(lambda s: s["guardian"]["traps"]["on"])["guardian"]["traps"]["count"], 5)
        self.assertEqual(self.press("traps-off")[0], 200)
        self.assertEqual(list((Path(self.folder) / "home").iterdir()), [])
        self.press("guardian-done")
        self.reading(lambda s: not s["guardian"]["advice"]["findings"])
        self.press("demo")
        demo = self.reading(lambda s: s["mode"] == "demo")
        self.assertEqual(sum(f["count"] for f in demo["guardian"]["advice"]["findings"]), 6)

    def test_invalid_saved_counts_do_not_stop_publication(self):
        with tempfile.TemporaryDirectory() as folder:
            app = desktop(folder)
            app.model.sample()
            db = service.Totals(Path(folder) / "counts.sqlite3")
            try:
                db.record(app.model.timestamp - 30, (b"invalid", 0, None))
            finally:
                db.close()
            with self.assertRaisesRegex(ValueError, "Saving is off"):
                app.save(True)
            app.publish()
            state = json.loads(app.text)
            self.assertFalse(state["saving"])
            self.assertEqual(state["history"], [])
            self.assertIn("Saving is off", state["storage_note"])
            self.assertEqual(state["counts"]["established"], 2)
            self.assertFalse(state["paused"])
            db = service.Totals(Path(folder) / "counts.sqlite3")
            try:
                self.assertEqual(db.con.execute("SELECT established FROM totals ORDER BY at LIMIT 1").fetchone(),
                                 (b"invalid",))
            finally:
                db.close()

    def test_saved_counts_are_optional_and_counts_only(self):
        self.reading(lambda s: "rows" in s)
        self.assertFalse((Path(self.folder) / "counts.sqlite3").exists())
        self.assertEqual(self.press("save", True)[0], 200)
        state = self.reading(lambda s: s["saving"])
        self.assertEqual(len(state["history"][0]), 4)
        self.assertNotIn(b"sample.exe", (Path(self.folder) / "counts.sqlite3").read_bytes())
        self.press("save", False)
        self.assertEqual(self.reading()["history"], [])

    def test_failed_reading_is_reported(self):
        self.reading(lambda s: "rows" in s)
        with mock.patch.object(self.desktop.model, "sample", side_effect=OSError):
            state = self.reading(lambda s: s["error"])
        self.assertTrue(state["paused"])
        self.press("resume")
        self.assertEqual(self.reading()["error"], "")

    def test_stream_keeps_the_app_open_until_the_window_closes(self):
        self.assertFalse(self.server.abandoned(0))    # Still waiting for a first window.
        connection = HTTPConnection("127.0.0.1", self.server.server_port, timeout=10)
        connection.request("GET", "/stream", headers={"Cookie": f"{self.server.cookie}={self.server.key}"})
        reply = connection.getresponse()
        while not (line := reply.readline()).startswith(b"data: "):
            self.assertTrue(line)
        self.assertIn("mode", json.loads(line[6:]))
        self.assertEqual(self.server.windows, 1)
        self.assertFalse(self.server.abandoned(0))
        reply.close()
        connection.close()
        deadline = time.monotonic() + 10
        while not self.server.abandoned(0):
            self.assertLess(time.monotonic(), deadline)
            time.sleep(0.02)

    def test_second_start_reuses_this_copy(self):
        saved = Path(self.folder) / "session.json"
        self.assertIsNone(window.running(saved, "this build"))
        saved.write_text(json.dumps(dict(port=self.server.server_port, key=self.server.key)), encoding="ascii")
        self.assertEqual(window.running(saved, "this build")["port"], self.server.server_port)
        self.assertFalse(self.server.quit)
        self.assertIsNone(window.running(saved, "newer build"))
        self.assertTrue(self.server.quit)
        saved.write_text(json.dumps(dict(port=self.server.server_port, key="old")), encoding="ascii")
        self.assertIsNone(window.running(saved, "this build"))

    def test_second_start_asks_the_running_copy(self):
        """The Start menu shortcuts must work when a Demo or paused window is already open."""
        (Path(self.folder) / "session.json").write_text(
            json.dumps(dict(port=self.server.server_port, key=self.server.key)), encoding="ascii")
        build = str(Path(window.__file__).resolve().parent)
        self.server.build = build
        with mock.patch.object(window, "installed_folder", return_value=Path(self.folder)), \
                mock.patch.object(window.ctypes, "windll", create=True) as windll, \
                mock.patch.object(window, "open_window") as opened, \
                mock.patch.object(service, "INTERVAL", 60):    # No scheduled reading comes to help.
            windll.shell32.IsUserAnAdmin.return_value = 0
            self.press("demo")
            window.run(True)
            self.assertTrue(self.desktop.live)
            self.press("demo")
            window.run(False)
            self.assertFalse(self.desktop.live)
            window.run(True, inspect=True)
            self.assertIsNotNone(self.desktop.sensor.process)
            model = self.desktop.model
            self.press("pause")
            window.run(True)
            self.assertFalse(self.desktop.paused)
            self.assertIs(self.desktop.model, model)
            self.assertEqual(opened.call_count, 4)

    def test_lookup(self):
        def answer(text):
            return json.loads(self.ask("GET", "/lookup?q=" + text)[1])
        self.assertEqual({a["matches"][0]["service_name"] for a in answer("443")["answers"]}, {"https"})
        self.assertEqual(len(answer("udp%2053")["answers"]), 1)
        self.assertEqual(answer("8.8.8.8")["scope"], "Public")
        for text in ("", "99999", "example.com", "tcp", "%E2%91%A0"):
            self.assertIn("error", answer(text))


class GuardianTests(unittest.TestCase):
    """Decoy files in a throwaway folder, and a made-up model."""

    def setUp(self):
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.now = 1797000000
        self.guardian = advice(self.folder, clock=lambda: self.now)
        self.traps = self.guardian.traps
        self.traps.clock = lambda: self.now
        self.home = self.traps.home

    def plant(self):
        self.traps.plant()
        self.now += guardian.SETTLE
        self.traps.check()
        self.assertEqual(self.traps.snapshot()["touched"], [])
        return Path(self.traps.record["folder"])

    def rules(self):
        self.traps.check()
        return {t["file"]: t["rule"] for t in self.traps.snapshot()["touched"]}

    def test_decoys_report_each_kind_of_touch(self):
        folder = self.plant()
        names = list(self.traps.record["files"])
        self.assertEqual(sorted(p.name for p in folder.iterdir()), sorted(names))
        self.assertEqual(self.rules(), {})
        (folder / names[0]).write_text("changed", encoding="utf-8")
        (folder / names[1]).unlink()
        (folder / names[2]).rename(folder / "locked.bin")
        expected = {names[0]: "CANARY_MODIFIED", names[1]: "CANARY_REMOVED", names[2]: "CANARY_REMOVED"}
        if self.traps.record["reads"]:
            (folder / names[3]).read_bytes()
            expected[names[3]] = "CANARY_READ"
        self.assertEqual(self.rules(), expected)
        # A new start of the app remembers it, and what was touched while it was closed is found then.
        (folder / names[4]).write_text("changed too", encoding="utf-8")
        again = guardian.Traps(self.traps.path, home=self.home)
        again.check()
        self.assertEqual(len(again.snapshot()["touched"]), len(expected) + 1)
        self.guardian.look(demo=False)
        self.assertEqual(self.guardian.snapshot()["advice"]["level"], "act_now")
        # Files somebody changed or added are kept: they are evidence.
        message = self.traps.remove()
        self.assertIn("stay in", message)
        self.assertEqual({p.name for p in folder.iterdir()}, {names[0], names[4], "locked.bin"})
        self.assertFalse(self.traps.path.exists())

    def test_owner_can_open_one_and_watch_again(self):
        folder = self.plant()
        if not self.traps.record["reads"]:
            self.skipTest("this disk does not record when a file was opened")
        name = next(iter(self.traps.record["files"]))
        for _ in range(2):
            (folder / name).read_bytes()
            self.assertEqual(self.rules(), {name: "CANARY_READ"})
            self.traps.mine()
            self.assertEqual(self.rules(), {})

    def test_owners_own_change_starts_a_fresh_set(self):
        folder = self.plant()
        (folder / next(iter(self.traps.record["files"]))).write_text("mine", encoding="utf-8")
        self.traps.check()
        self.traps.mine()
        self.assertEqual(self.traps.snapshot()["touched"], [])
        self.assertNotEqual(self.traps.record["folder"], str(folder))

    def test_an_existing_folder_is_never_used_or_removed(self):
        mine = self.home / "Account backups"
        mine.mkdir()
        (mine / "passwords.txt").write_text("real", encoding="utf-8")
        folder = self.plant()
        self.assertNotEqual(folder, mine)
        with self.assertRaises(ValueError):
            self.traps.plant()
        self.assertEqual(self.traps.remove(), "Decoy files are removed.")
        self.assertEqual((mine / "passwords.txt").read_text(encoding="utf-8"), "real")
        self.assertFalse(folder.exists())

    def test_an_altered_record_is_ignored(self):
        self.plant()
        good = json.loads(self.traps.path.read_text(encoding="utf-8"))
        for change in (dict(folder=str(self.folder / "elsewhere" / "x")), dict(files={}), dict(touched=[1]),
                       dict(files={"../../x": good["files"]["passwords.txt"]}), dict(made="x")):
            guardian.save_json(self.traps.path, {**good, **change})
            self.assertIsNone(guardian.Traps(self.traps.path, home=self.home).record, change)

    def test_a_half_made_set_is_taken_back(self):
        with mock.patch.object(self.traps, "write", side_effect=OSError("disk full")), self.assertRaises(OSError):
            self.traps.plant()
        self.assertEqual(list(self.home.iterdir()), [])
        self.assertFalse(self.traps.snapshot()["on"])

    def wait(self):
        self.guardian.job.join(10)
        self.assertFalse(self.guardian.job.is_alive())

    def test_local_model_adds_only_to_the_findings_it_saw(self):
        self.guardian.models = [dict(name="small:4b", size=3 * 10**9, thinks=False)]
        self.guardian.choose("small:4b")
        self.assertEqual(advice(self.folder).model, "small:4b")
        reply = dict(level="act_now", steps=["check_signins"], traps=[], explanation="Someone may be inside.", left_out="")
        with mock.patch.object(advisor, "ask", return_value=reply) as asked:
            self.guardian.look(demo=True, sample=[("PORT_SCAN", "MEDIUM")])
            self.guardian.ask_by_itself()
            asked.assert_not_called()                       # never by itself about made-up findings
            self.guardian.look(demo=False, alerts=2)
            self.guardian.ask_by_itself()
            self.wait()
            self.guardian.ask_by_itself()
            asked.assert_called_once()
            shown = self.guardian.snapshot()
            self.assertTrue(shown["advice"]["raised_by_model"])
            self.assertEqual(shown["advice"]["explanation"], "Someone may be inside.")
            # Something else was found since: the old answer is not shown for it.
            self.guardian.look(demo=False, alerts=2, blocked=1)
            self.assertIsNone(self.guardian.snapshot()["answered"])
            asked.side_effect = advisor.AdviceError("Ollama is not running on this machine.")
            self.guardian.ask_now()
            self.wait()
            shown = self.guardian.snapshot()
            self.assertIn("not running", shown["failed"])
            self.assertEqual(shown["advice"]["level"], "look_today")
        self.guardian.off()
        self.assertEqual(advice(self.folder).model, "")

    def test_practice_run_is_shown(self):
        self.guardian.models = [dict(name="small:4b", size=3 * 10**9, thinks=False)]
        self.guardian.choose("small:4b")
        with mock.patch.object(advisor, "ask", side_effect=advisor.AdviceError("no answer")):
            self.guardian.test_now()
            self.wait()
        self.assertEqual((self.guardian.snapshot()["test"]["fits"], self.guardian.snapshot()["doing"]), (0, ""))

    def test_findings_become_rules_and_counts(self):
        at = self.now - 600
        stamp = time.strftime("%H:%M:%S", time.localtime(at))
        self.guardian.look(demo=False, review=[(stamp, "MEDIUM", "New TCP listener", "secret.exe", "192.0.2.9", 1, 0)],
                           groups=[(2001219, [(at, 2, "x"), (at + 60, 2, "x")]), (7, [(at, 1, "x")])], blocked=3)
        found = {f["rule"]: (f["severity"], f["count"], f["minutes_ago"]) for f in self.guardian.case["findings"]}
        self.assertEqual(found, dict(NEW_LISTENER=("MEDIUM", 1, 10), SSH_SCAN=("MEDIUM", 2, 9),
                                     WARNING_PATTERN=("HIGH", 1, 10), REPUTATION_BLOCK=("LOW", 3, None)))
        self.assertNotIn("secret", json.dumps(self.guardian.snapshot()))


class SharedLookTests(unittest.TestCase):
    def test_reopen_requires_a_completed_app_update_independent_of_rules(self):
        folder = self.enterContext(tempfile.TemporaryDirectory())
        app = desktop(folder, live=False)
        job = app.updates = service.DesktopUpdates()
        job.running = "a" * 40
        job.rules = mock.Mock(process=None)
        with mock.patch.object(service.os, "startfile", create=True) as launch:
            for code, feed_ok, can_reopen in ((0, False, True), (17, True, False),
                                              (12, True, False), (10, True, False)):
                with self.subTest(code=code):
                    launch.reset_mock()
                    job.rules.succeeded = feed_ok
                    job.rules.message = "ET Open validated" if feed_ok else "ET Open canceled"
                    job.app = mock.Mock()
                    job.app.poll.return_value = code
                    self.assertFalse(app.state()["update"]["reopen"])
                    job.poll()
                    result = app.state()["update"]
                    self.assertEqual(result["reopen"], can_reopen)
                    self.assertEqual(result["ok"], code == 10)
                    self.assertIn(job.rules.message, result["message"])
                    if can_reopen:
                        app.reopen()
                        launch.assert_called_once_with(service.START_LINK)
                    else:
                        self.assertRaises(ValueError, app.reopen)
                        launch.assert_not_called()
                    self.assertEqual(app.state()["startup_revision"], "a" * 40)

    @unittest.skipUnless(OFFLINE_EDGE or OFFLINE_CHROME, "opt-in offline browser check")
    def test_history_refresh_preserves_focus_counts_and_csv(self):
        from playwright.sync_api import sync_playwright

        folder = self.enterContext(tempfile.TemporaryDirectory())
        engine = self.enterContext(sync_playwright())
        browser = engine.chromium.launch(channel="msedge" if OFFLINE_EDGE else "chrome")
        self.addCleanup(browser.close)
        page = browser.new_page(viewport={"width": 390, "height": 840})
        page.context.set_offline(True)
        page.set_content(server.page().decode())
        page.add_style_tag(content=server.styles().decode())
        page.evaluate("""() => {
            window.EventSource = class { constructor() { window.fixture = this; } };
            window.fetch = async () => ({ok:false});
        }""")
        page.add_script_tag(content=server.script().decode())
        send = "s => window.fixture.onmessage({data:JSON.stringify(s)})"
        state = desktop(folder).state()
        state["truncated"] = True
        state["history"] = [[1800000000-i*30, i, 2, 3] for i in range(301)]
        page.evaluate(send, state)
        page.evaluate("location.hash = 'evidence/history'")
        more = page.locator("#w-ev-count button")
        more.focus()
        self.assertNotIn("sockets", page.inner_text("#w-ev-count"))
        page.evaluate(send, state)
        self.assertTrue(more.evaluate("node => document.activeElement === node"))
        self.assertEqual(page.locator("#w-ev-rows tr").count(), 300)
        page.keyboard.press("Enter")
        self.assertEqual(page.locator("#w-ev-rows tr").count(), 301)
        # Clicking a cell and pressing Enter must resolve the current visible record.
        first = page.locator("#w-ev-rows tr").first
        first.locator("td").nth(1).click()
        self.assertEqual(page.locator("#w-detail-body dd").nth(1).inner_text(), "0")
        page.click("#w-detail-close")
        page.click("#w-ev-head th:nth-child(2) button")
        page.click("#w-ev-head th:nth-child(2) button")
        first.press("Enter")
        self.assertEqual(page.locator("#w-detail-body dd").nth(1).inner_text(), "300")
        page.keyboard.press("Escape")
        stable = first.element_handle()
        state["history"][0][1] = 874321
        state["history"][0][3] = None
        page.evaluate(send, state)
        # The new maximum changes position. Reuse a row only when all fields still match.
        self.assertFalse(stable.evaluate("row => row.isConnected"))
        stable = first.element_handle()
        state["history"][1][2] = 4
        page.evaluate(send, state)
        self.assertTrue(stable.evaluate("row => row.isConnected"))
        page.fill("#w-ev-search", "874321")
        self.assertEqual(page.locator("#w-ev-rows tr").count(), 1)
        first.press("Enter")
        self.assertEqual(page.locator("#w-detail-body dd").nth(1).inner_text(), "874321")
        self.assertEqual(page.locator("#w-detail-body dd").nth(3).inner_text(), "—")
        page.keyboard.press("Escape")
        with page.expect_download() as saved:
            page.click("#w-csv")
        output = Path(folder) / "filtered.csv"
        saved.value.save_as(output)
        lines = output.read_text(encoding="utf-8-sig").splitlines()
        self.assertEqual(len(lines), 2)
        self.assertIn("874321", lines[1])
        state.update(history=[], saving=True, storage_note="")
        page.evaluate(send, state)
        self.assertIn("No saved counts", page.inner_text("#w-ev-count"))
        state.update(saving=False, storage_note="Storage unavailable")
        page.evaluate(send, state)
        self.assertEqual(page.inner_text("#w-ev-count"), "Storage unavailable")
        self.assertTrue(page.is_disabled("#w-csv"))
        self.assertEqual(page.locator("#w-ev-rows tr").count(), 0)

    @unittest.skipUnless(OFFLINE_EDGE or OFFLINE_CHROME, "opt-in offline browser check")
    def test_ssh_review_preserves_evidence_and_does_not_merge_boot(self):
        from playwright.sync_api import sync_playwright
        from datetime import datetime, timezone
        from megalodon_windows.inspection import Events

        folder = self.enterContext(tempfile.TemporaryDirectory())
        app = desktop(folder)
        app.model.sample()
        events = app.sensor.events = Events()
        app.sensor.process = object()
        app.defender.rows = [("now", "Policy", "Fixture", "status", "-", "-")]
        app.defender.boot_rows = [("now", "Status", "Fixture", "status", "-", "-")]
        app.defender.boot = dict(fresh=True, at=1800000000)
        app.defender.alert_details = {"fixture": (2001219, [(1800000000, 2)])}
        clock = self.enterContext(mock.patch("megalodon_windows.inspection.time"))
        wall, tick = clock.time, clock.monotonic
        for i in range(20):
            tick.return_value = 160 * i
            wall.return_value = 1800000000 + tick.return_value
            stamp = datetime.fromtimestamp(wall.return_value, timezone.utc).isoformat()
            events.accept(dict(event_type="alert", timestamp=stamp, src_ip="192.0.2.7",
                               dest_ip="198.51.100.9", dest_port=22, proto="TCP",
                               alert=dict(signature_id=2001219, signature="<b>Fixture", gid=1,
                                          rev=20, severity=1 if i == 2 else 2)))
            if i == 0:
                first_alert = app.state()
        events.accept(dict(event_type="stats", timestamp=stamp,
                           stats=dict(decoder=dict(pkts=3000), capture=dict(kernel_drops=0))))
        source = app.state()
        self.assertEqual(len(source["protection"]["rows"]), 22)
        engine = self.enterContext(sync_playwright())
        browser = engine.chromium.launch(channel="msedge" if OFFLINE_EDGE else "chrome")
        self.addCleanup(browser.close)
        page = browser.new_page(viewport={"width": 1280, "height": 880})
        page.context.set_offline(True)
        page.set_content(server.page().decode())
        page.add_style_tag(content=server.styles().decode())
        page.evaluate("""() => {
            window.EventSource = class { constructor() { window.fixture = this; } };
            window.fetch = async () => ({ok:false});
            location.hash = 'hud';
        }""")
        page.add_script_tag(content=server.script().decode())
        send = "s => window.fixture.onmessage({data:JSON.stringify(s)})"
        page.evaluate(send, first_alert)
        preview = page.locator("#w-latest button").filter(has_text="SSH activity")
        key = preview.get_attribute("data-key")
        previous_time = preview.locator("small").inner_text()
        self.assertIn("1 alert", preview.inner_text())
        self.assertIn("Medium", preview.inner_text())
        page.evaluate(send, source)
        self.assertEqual(preview.get_attribute("data-key"), key)
        self.assertIn("20 alerts", preview.inner_text())
        self.assertIn("High", preview.inner_text())
        self.assertNotEqual(preview.locator("small").inner_text(), previous_time)
        preview.click()
        page.wait_for_selector("#w-pick .w-records")
        self.assertEqual(page.locator("#w-feed-list button").count(), 2)
        self.assertIn("High", page.inner_text("#w-pick"))
        self.assertIn("160 s", page.inner_text("#w-pick"))
        self.assertIn("1 receipt", page.inner_text("#w-pick"))
        page.click(".w-records summary")
        self.assertEqual(page.inner_text(".w-records .w-log").count("<b>Fixture"), 20)
        self.assertFalse(page.locator(".w-records b").count())
        page.evaluate("window.fixture.onerror()")
        self.assertIn("No current reading", page.inner_text("#w-pick"))
        source["inspect"]["ssh"][0].update(clock=True, median=None, regular=False)
        page.evaluate(send, source)
        self.assertIn("Timing uncertain", page.inner_text("#w-pick"))
        self.assertFalse(page.locator(".w-bars").count())
        page.set_viewport_size({"width": 390, "height": 840})
        self.assertLessEqual(page.evaluate("document.documentElement.scrollWidth"), 390)
        page.evaluate(send, desktop(folder, False).state())
        self.assertFalse(page.locator(".w-records").count())

    @unittest.skipUnless(OFFLINE_EDGE or OFFLINE_CHROME, "opt-in offline browser check")
    def test_report_follows_its_source_mode(self):
        from playwright.sync_api import sync_playwright

        folder = self.enterContext(tempfile.TemporaryDirectory())
        engine = self.enterContext(sync_playwright())
        browser = engine.chromium.launch(channel="msedge" if OFFLINE_EDGE else "chrome")
        self.addCleanup(browser.close)
        for live in (False, True):
            page = browser.new_page(viewport={"width": 880, "height": 580})
            page.context.set_offline(True)
            page.set_content(server.page().decode())
            page.add_style_tag(content=server.styles().decode())
            page.evaluate("""() => {
                window.EventSource = class { constructor() { window.fixture = this; } };
                window.fetch = async () => ({ok:false});
            }""")
            page.add_script_tag(content=server.script().decode())
            send = "s => window.fixture.onmessage({data:JSON.stringify(s)})"
            source = desktop(folder, live).state()
            other = desktop(folder, not live).state()
            page.evaluate(send, source)
            page.keyboard.press("F1")
            page.wait_for_selector("#room-help")
            self.assertEqual(page.inner_text("#w-startup"), source["startup_revision"])
            page.click("#tab-reports")
            page.click("#w-report-make")
            page.evaluate(send, other)
            self.assertTrue(page.is_hidden("#w-report"))
            for control in ("#w-report-json", "#w-report-print"):
                self.assertTrue(page.is_disabled(control))
            page.evaluate(send, source)
            self.assertTrue(page.is_visible("#w-report"))
            with page.expect_download() as saved:
                page.click("#w-report-json")
            path = Path(folder) / (source["mode"] + " report.json")
            saved.value.save_as(path)
            page.evaluate(send, other)
            page.click("#w-report-make")
            self.assertTrue(page.is_enabled("#w-report-json"))
            page.close()
            data = json.loads(path.read_bytes())
            self.assertEqual((data["mode"], data["build"]), (source["mode"], source["build"]))
            self.assertTrue(data["made"])

    def test_every_wording_change_still_fits_the_shared_globe(self):
        for old, _ in server.WORDS:
            self.assertEqual(server.HORIZON_FACTORY.count(old), 1, old)

    def test_page_and_script_agree(self):
        import re
        page = server.page().decode()
        script = (PAGE / "app.js").read_text(encoding="utf-8")
        ids = re.findall(r'\bid="([^"]+)"', page)
        self.assertEqual(sorted(server.atlas()), sorted(server.ATLAS_HTML))
        self.assertLess(ids.index("ki-atlas-frame"), ids.index("ki-atlas-mix"))
        self.assertEqual(len(ids), len(set(ids)))
        for name in re.findall(r"\bel\('([a-z-]+)'\)", script):
            self.assertIn(name, ids)
        for name in re.findall(r"data-h[zv]=([a-z]+)\]", script):
            self.assertRegex(page, f'data-h[zv]="{name}"')


VICTIMS = json.dumps([
    dict(victim="Fictional Clinic", group="demo-group", country="DE", activity="Healthcare", discovered="2026-12-20",
         attackdate="2026-12-18", claim_url="http://example.onion/", description="never kept"),
    dict(victim="Sample Works", group="demo-group", country="US", activity="", discovered="2026-12-21")]).encode()
INCIDENTS = ("incident_id,name,start_date,incident_type,receiver_country_alpha_2_code,receiver_category,initiator_country\n"
             "7,Made-up incident,03.02.2024,Data theft,FR,Media,Unknown\n").encode()
CATALOG = json.dumps(dict(catalogVersion="2026.12.15", count=1, vulnerabilities=[dict(
    cveID="CVE-2026-0001", dateAdded="2026-12-15", vulnerabilityName="Demo <b>flaw</b>", vendorProject="Fictional",
    product="Demo\u202fApp")])).encode()


def headlines(host, zone="+0000"):
    return (f'<rss version="2.0"><channel><item><title>Demo advice</title><link>https://{host}/news/demo</link>'
            f"<pubDate>Wed, 09 Dec 2026 12:00:00 {zone}</pubDate><description>CVE-2026-0002</description></item>"
            "</channel></rss>").encode()


class FeedTests(unittest.TestCase):
    """Public lists, from made-up replies. No publisher is contacted."""

    def setUp(self):
        from megalodon import incident_atlas, news
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory())) / "feeds"
        self.enterContext(mock.patch.object(feeds, "license_identity", return_value=feeds.kev_license()))
        self.replies = {incident_atlas.RANSOMWARE_URL: VICTIMS, incident_atlas.EUREPOC_URL: INCIDENTS,
                        news.CATALOG["kev"]["terms"]: b"terms", news.CATALOG["kev"]["url"]: CATALOG,
                        news.CATALOG["ncsc"]["url"]: headlines("www.ncsc.gov.uk"),
                        news.CATALOG["certeu"]["url"]: headlines("cert.europa.eu", "CET")}
        self.now, self.asked = 1797000000, []
        self.feeds = self.make()

    def make(self):
        def reply(url, limit, etag=None, *, stop=None):
            self.asked.append(url)
            if self.replies[url] is None:
                raise ValueError("offline")
            return self.replies[url], None
        made = feeds.Feeds(self.folder, clock=lambda: self.now, downloader=reply)
        self.addCleanup(made.close)
        return made

    def settle(self, made=None):
        made = made or self.feeds
        for worker in (made.news.worker, made.incidents.worker):
            if worker:
                worker.join(10)
        return made.summary(), made.news.snapshot(), made.incidents.snapshot()

    def test_a_root_windows_has_not_added_yet_is_asked_for_once(self):
        def refused(code):
            reason = ssl.SSLCertVerificationError(1, "certificate verify failed")
            reason.verify_code = code
            return URLError(reason)
        url = "https://cert.europa.eu/publications/security-advisories-rss"
        cases = (("win32", [refused(19), (b"ok", None)], 1, 2, None),     # Windows added the root.
                 ("win32", [refused(20), refused(20)], 1, 2, URLError),   # Windows did not trust it either.
                 ("win32", [refused(10)], 0, 1, URLError),                # Expired. Never tried again.
                 ("win32", [refused(62)], 0, 1, URLError),                # Another site's certificate.
                 ("win32", [URLError("offline")], 0, 1, URLError),
                 ("linux", [refused(19)], 0, 1, URLError))
        for platform, replies, met, tries, wrong in cases:
            with self.subTest(platform=platform, replies=replies), mock.patch.object(feeds.sys, "platform", platform), \
                    mock.patch.object(feeds, "_fetch", side_effect=replies) as fetch, \
                    mock.patch.object(feeds.subprocess, "run", side_effect=TimeoutExpired("x", 30)) as run:
                if wrong:
                    self.assertRaises(wrong, feeds.download, url, 99)
                else:
                    self.assertEqual(feeds.download(url, 99), (b"ok", None))
                self.assertEqual((run.call_count, fetch.call_count), (met, tries))
                if met:    # The address travels beside the fixed command, never inside it.
                    self.assertEqual(run.call_args.kwargs["env"]["MEGALODON_PUBLISHER"], url)
                    self.assertNotIn(url, "".join(run.call_args.args[0]))
        self.assertNotIn("ServerCertificateValidationCallback", feeds.MEET_PUBLISHER)

    def test_nothing_is_asked_until_it_is_turned_on(self):
        self.feeds.poll()
        self.feeds.incidents.tick()
        summary, news, atlas = self.settle()
        self.assertEqual((self.asked, summary["on"], news["rows"], atlas["rows"]), ([], False, [], []))
        for wrong in ({"action": "configure", "url": "https://attacker.example"}, {"action": "open"}, {}):
            self.assertRaises(ValueError, self.feeds.incidents.action, wrong)

    def test_one_switch_brings_the_map_and_the_news(self):
        self.feeds.on()
        summary, news, atlas = self.settle()
        self.assertEqual((summary["on"], summary["busy"], summary["failed"], summary["incidents"]), (True, False, [], 3))
        self.assertEqual(sorted(self.asked), sorted(self.replies))
        self.assertEqual({r["title"] for r in atlas["rows"]}, {"Fictional Clinic", "Sample Works", "Made-up incident"})
        self.assertEqual([r["source"] for r in news["rows"]], ["kev", "ncsc", "certeu"])
        self.assertEqual(news["rows"][0]["about"], "Fictional · Demo App")
        kept = b"".join(p.read_bytes() for p in self.folder.rglob("*") if p.is_file() and p.suffix != ".gz")
        self.assertNotIn(b"onion", kept)
        self.assertNotIn(b"never kept", json.dumps(atlas).encode())
        # A restart reads the saved copy and does not ask again right away.
        asked = len(self.asked)
        again = self.make()
        again.poll()
        again.incidents.tick()
        self.assertEqual(self.settle(again)[1]["rows"], news["rows"])
        self.assertEqual(len(self.settle(again)[2]["rows"]), 3)
        self.assertEqual(len(self.asked), asked)
        self.now += 7 * 3600
        again.poll()
        self.settle(again)
        self.assertGreater(len(self.asked), asked)
        again.off()
        asked = len(self.asked)
        self.now += 7 * 86400
        again.poll()
        again.incidents.tick()
        self.assertEqual((len(self.asked), again.summary()["on"]), (asked, False))
        self.assertTrue(self.settle(again)[1]["rows"])

    def test_one_failure_keeps_the_rest_and_can_be_retried(self):
        self.feeds.on()
        before = self.settle()
        for url in self.replies:
            if "ncsc" in url or "ransomware" in url:
                self.replies[url] = None
        self.now += 7 * 3600
        self.feeds.check()
        summary, news, atlas = self.settle()
        self.assertEqual(sorted(summary["failed"]), ["ncsc", "rl"])
        self.assertEqual(news["rows"], before[1]["rows"])
        self.assertEqual(len(atlas["rows"]), 3)
        asked = len(self.asked)
        self.feeds.check()
        self.settle()
        self.assertEqual(len(self.asked), asked)
        self.now += 61
        self.assertIn("Checking", self.feeds.check())
        self.settle()
        self.assertGreater(len(self.asked), asked)

    def test_changed_files_cannot_choose_a_link(self):
        self.feeds.on()
        self.settle()
        path = self.folder / "news.json"
        path.write_text(path.read_text().replace("https://www.ncsc.gov.uk/", "https://attacker.example/"))
        self.assertEqual(self.make().news.snapshot()["rows"], [])
        for damaged in ("{", "[]", '{"schema": 1}', "null"):
            path.write_text(damaged)
            (self.folder / "incidents/state.json").write_text(damaged)
            self.assertFalse(self.make().summary()["on"], damaged)

    def test_only_reviewed_addresses_can_be_downloaded(self):
        with mock.patch("urllib.request.build_opener") as opener:
            for url in ("https://attacker.example/", "http://api.ransomware.live/v2/recentvictims", "file:///c:/x"):
                self.assertRaises(ValueError, feeds.download, url, 1000)
            opener.assert_not_called()


class AppTests(unittest.TestCase):
    def test_only_listed_apps(self):
        with mock.patch.object(apps.subprocess, "Popen") as start, \
                mock.patch.object(apps.webbrowser, "open") as site, \
                mock.patch.object(apps, "location", return_value=None):
            companion = apps.Apps()
            for action in (companion.open, companion.install, companion.site):
                for key in ("cmd.exe", "https://attacker.example", "../git"):
                    self.assertRaises(ValueError, action, key)
            self.assertRaises(ValueError, companion.open, "wireshark")
            self.assertRaises(ValueError, companion.install, "npcap")
            start.assert_not_called()
            site.assert_not_called()
            with mock.patch.object(apps.os.path, "lexists", return_value=True):
                companion.install("wireshark")
            self.assertIn(apps.APPS["wireshark"]["winget"], start.call_args.args[0])
            companion.site("npcap")
            site.assert_called_once_with("https://npcap.com/")

    def test_links_are_secure_and_core_apps_come_from_setup(self):
        for key, app in apps.APPS.items():
            self.assertTrue(app["site"].startswith("https://"))
            self.assertEqual("winget" in app, app["role"] != "core" and key != "nmap")


class StartupTests(unittest.TestCase):
    def setUp(self):
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.apps, self.updates = mock.Mock(), mock.Mock()

    def new(self):
        return startup.Startup(self.folder, self.apps, self.updates)

    def test_ollama_starts_once_in_live_and_github_waits_for_a_choice(self):
        with mock.patch.object(startup, "Thread", side_effect=lambda target, args=(), **_: mock.Mock(start=lambda: target(*args))):
            subject = self.new()
            subject.begin()
            subject.begin()
            self.apps.start_hidden.assert_called_once_with("ollama")
            self.updates.look.assert_not_called()
            subject.toggle("check")
            self.updates.look.assert_called_once()
            self.apps.start_hidden.assert_called_once()
            subject.toggle("ollama")
            self.apps.reset_mock()
            later = self.new()
            self.assertEqual((later.choices["ollama"], later.choices["check"]), (False, True))
            later.begin()
            self.apps.start_hidden.assert_not_called()
            self.assertRaises(ValueError, later.toggle, "wireshark")

    def test_demo_starts_no_support_app(self):
        subject = desktop(self.folder, live=False)
        subject.startup.begin = mock.Mock()
        subject.tick()
        subject.startup.begin.assert_not_called()
        subject.switch(True)
        subject.tick()
        subject.startup.begin.assert_called_once()
        subject.release()

    def test_damaged_choices_fall_back(self):
        for text in ("", "[]", '{"ollama": 5, "icon": "yes"}'):
            (self.folder / "startup.json").write_text(text, encoding="ascii")
            subject = self.new()
            self.assertEqual((subject.choices, subject.icon_made), (startup.DEFAULTS, False))

    def test_icon_is_made_once_and_never_over_another(self):
        with mock.patch.object(startup.subprocess, "run", return_value=mock.Mock(returncode=3)) as run:
            subject = self.new()
            self.assertRaisesRegex(ValueError, "left alone", subject.icon)
            self.assertFalse(self.new().icon_made)
            run.return_value.returncode = 0
            subject.first_icon()
            self.new().first_icon()
            self.assertEqual(run.call_count, 2)

    def test_protection_start_reports_what_happened(self):
        with mock.patch.object(startup.subprocess, "Popen") as start:
            subject = self.new()
            for code, words in ((0, "was started"), (3, "turned off"), (4, "not found"), (1223, "permission"), (9, "could not")):
                start.return_value.poll.return_value = None
                subject.start_monitor()
                subject.start_monitor()
                self.assertFalse(subject.poll())
                self.assertTrue(subject.snapshot()["starting"])
                start.return_value.poll.return_value = code
                self.assertTrue(subject.poll())
                self.assertIn(words, subject.snapshot()["message"])
            self.assertEqual(start.call_count, 5)

    def test_ollama_is_left_alone_when_it_answers(self):
        with mock.patch.object(apps, "location", return_value=Path("ollama app.exe")), \
                mock.patch.object(apps.subprocess, "Popen") as start, \
                mock.patch.object(apps, "local_models", return_value=[]) as models:
            companion = apps.Apps()
            companion.start_hidden("ollama")
            start.assert_not_called()
            models.return_value = None
            companion.start_hidden("ollama")
            self.assertEqual(start.call_args.args[0], ["ollama app.exe", "hidden"])
            self.assertRaises(ValueError, companion.start_hidden, "wireshark")

    def test_looking_for_a_version_only_offers(self):
        job = updates.DesktopUpdates()
        job.running = "a" * 40
        with mock.patch.object(updates, "location", return_value=Path("git.exe")), \
                mock.patch.object(updates.subprocess, "run") as run, \
                mock.patch.object(updates.subprocess, "Popen") as start:
            for code, answer, offer in ((0, b"b" * 40 + b"\trefs/heads/main\n", "b" * 40), (0, b"a" * 40 + b"\trefs/heads/main\n", ""),
                                        (2, b"", ""), (0, b"<html>", "")):
                run.return_value = mock.Mock(returncode=code, stdout=answer)
                job.offer = ""
                job.look()
                self.assertEqual(job.offer, offer)
            run.side_effect = updates.subprocess.TimeoutExpired("git", 30)
            job.look()
            job.running = ""
            run.reset_mock(side_effect=True)
            job.look()
            run.assert_not_called()
            start.assert_not_called()


def tiny_map():
    """A two-node MaxMind-format file: 0.0.0.0/2 is a made-up place and the rest is empty."""
    def text(value):
        raw = value.encode()
        return bytes([0x40 | len(raw)]) + raw

    def table(items):
        return bytes([0xE0 | len(items)]) + b"".join(text(k) + v for k, v in items)
    double = lambda v: b"\x68" + struct.pack(">d", v)
    record = table([("city", table([("names", table([("en", text("Sampleton"))]))])),
                    ("country", table([("iso_code", text("US"))])),
                    ("location", table([("latitude", double(10.5)), ("longitude", double(-20.25))]))])
    nodes = 2
    tree = b"".join(n.to_bytes(3, "big") for n in (1, nodes, nodes + 16, nodes))
    metadata = table([("node_count", b"\xc1\x02"), ("record_size", b"\xa1\x18"), ("ip_version", b"\xa1\x04"),
                      ("database_type", text("DBIP-City-Lite")), ("binary_format_major_version", b"\xa1\x02"),
                      ("binary_format_minor_version", b"\xa1\x00"), ("build_epoch", b"\x04\x02" + struct.pack(">I", 1796083200))])
    return tree + bytes(16) + record + b"\xab\xcd\xefMaxMind.com" + metadata


class MapTests(unittest.TestCase):
    def setUp(self):
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def test_reader(self):
        path = self.folder / "tiny.mmdb"
        path.write_bytes(tiny_map())
        database = Database(path)
        self.addCleanup(database.close)
        self.assertEqual(database.get("8.8.8.8")["city"]["names"]["en"], "Sampleton")
        self.assertIsNone(database.get("200.1.1.1"))

    def test_damaged_files_are_refused_not_followed(self):
        good = tiny_map()
        path = self.folder / "bad.mmdb"
        for bad in (b"", good[:20], good[:-30], good.replace(b"MaxMind.com", b"MaxMind.org"),
                    b"\xff" * 12 + good[12:]):
            path.write_bytes(bad)
            try:
                database = Database(path)
            except (ValueError, OSError):
                continue
            try:
                self.assertRaises(ValueError, database.get, "8.8.8.8")
            finally:
                database.close()

    def test_off_until_asked(self):
        with mock.patch("megalodon_windows.maps.fetch", side_effect=AssertionError("contacted a service")):
            maps = MapLocations(self.folder / "map")
            self.addCleanup(maps.close)
            maps.resume()
            self.assertEqual(maps.snapshot()["status"], "off")
            self.assertIsNone(maps.detail("8.8.8.8"))
            self.assertFalse((self.folder / "map").exists())


def link(target="", arguments="", *, wide=False, variable=""):
    """A made-up .lnk file, laid out as Windows writes one."""
    flags = (2 if target else 0) | 128 | (32 if arguments else 0)
    data = struct.pack("<I16sI", 76, bytes.fromhex("0114020000000000c000000000000046"), flags).ljust(76, b"\0")
    if target:
        head = 0x24 if wide else 0x1C
        base = ("?" if wide else target).encode("cp1252") + b"\0"
        body = base + b"\0" + ((target + "\0").encode("utf-16-le") + b"\0\0" if wide else b"")
        data += struct.pack("<7I", head + len(body), head, 1, 0, head, 0, head + len(base))
        data += struct.pack("<2I", head + len(base) + 1, head + len(body) - 2) if wide else b""
        data += body
    if arguments:
        data += struct.pack("<H", len(arguments)) + arguments.encode("utf-16-le")
    if variable:
        data += struct.pack("<2I", 0x314, 0xA0000001) + variable.encode("cp1252").ljust(260, b"\0")
        data += variable.encode("utf-16-le").ljust(520, b"\0")
    return data + b"\0" * 4


def listed_link(*steps, version=9, start=b"\x1f\x50" + b"\0" * 16):
    """A made-up .lnk file with only the list of folders, as Windows writes one for a target that is not there."""
    items = [start] if start else []
    for n, step in enumerate(steps):
        if step.endswith(":"):
            items.append(b"\x2f" + (step + "\\").encode("ascii").ljust(20, b"\0"))
            continue
        kind = bytes([0x32 if n == len(steps) - 1 else 0x31]) + b"\0" * 11
        if not version:         # only the name itself, in wide letters
            items.append(bytes([kind[0] | 4]) + kind[1:] + (step + "\0").encode("utf-16-le"))
            continue
        short = b"SHORT~1\0"
        extra = 2 + len(kind) + len(short)
        block = struct.pack("<HHI", 0, version, 0xBEEF0004).ljust({3: 20, 7: 38, 8: 42, 9: 46}[version], b"\0")
        items.append(kind + short + block + (step + "\0").encode("utf-16-le") + struct.pack("<H", extra))
    body = b"".join(struct.pack("<H", len(i) + 2) + i for i in items) + b"\0\0"
    return link()[:20] + struct.pack("<I", 129) + b"\0" * 52 + struct.pack("<H", len(body)) + body + b"\0" * 4


class LeftoversTests(unittest.TestCase):
    TEMP = r"C:\Users\ana\AppData\Local\Temp"

    def setUp(self):
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.env = dict(APPDATA=str(self.folder / "roaming"), LOCALAPPDATA=str(self.folder / "local"),
                        PROGRAMDATA=str(self.folder / "shared"), TEMP=self.TEMP, TMP=self.TEMP)
        self.start = Path(self.env["APPDATA"]) / "Microsoft/Windows/Start Menu/Programs/Startup"
        for base in ("APPDATA", "PROGRAMDATA"):
            (Path(self.env[base]) / "Microsoft/Windows/Start Menu/Programs/Startup").mkdir(parents=True)

    def look(self, *entries, unread=()):
        return leftovers.examine(self.env, lambda: ([("Run, your account", *entry) for entry in entries], list(unread)))

    def discord(self, name="Discord", version="app-1.0.9200"):
        folder = Path(self.env["LOCALAPPDATA"]) / name / version / "resources"
        folder.mkdir(parents=True)
        (folder / "app.asar").write_bytes(b"made up")
        return folder

    def test_ordinary_entries_are_not_reported(self):
        self.discord()
        result = self.look(("OneDrive", r'"C:\Users\ana\AppData\Local\Microsoft\OneDrive\OneDrive.exe" /background'),
                           ("Logger", r"C:\Program Files\Log App\log.exe --out " + self.TEMP + r"\log.txt"),
                           ("Templates", r"C:\Temporary Designs\show.exe"), ("Empty", ""),
                           ("WindowsSystemServiceHelper", r"C:\Program Files\Helper\helper.exe"))
        self.assertEqual(result["items"], [])
        self.assertEqual(result["results"], dict(name="not seen", temporary="not seen", discord="not seen"))
        self.assertEqual((result["entries"], result["unread"]), (5, []))

    def test_each_leftover_is_found(self):
        (self.discord("DiscordPTB") / "app").mkdir()
        result = self.look(("WindowsSystemService", r"C:\ProgramData\x\svc.exe"), ("windowssystemservice.exe", "svc"),
                           ("Updater", f'"{self.TEMP}\\up date.exe" --token hunter2'))
        self.assertEqual(result["results"], dict.fromkeys(leftovers.CHECKS, "found"))
        self.assertEqual([(i["check"], i["name"], i["path"]) for i in result["items"][:3]],
                         [("name", "WindowsSystemService", ""), ("name", "windowssystemservice.exe", ""),
                          ("temporary", "Updater", self.TEMP + r"\up date.exe")])
        self.assertEqual(result["items"][3]["name"], "DiscordPTB app-1.0.9200")
        self.assertNotIn("hunter2", json.dumps(result))

    def test_one_entry_can_show_two_signs(self):
        result = self.look(("WindowsSystemService", self.TEMP + r"\svc.exe"))
        self.assertEqual([i["check"] for i in result["items"]], ["name", "temporary"])
        self.assertEqual((result["results"]["name"], result["results"]["temporary"]), ("found", "found"))

    def test_arguments_never_reach_the_path(self):
        """An argument can be a password. A name that cannot be told from one is cut."""
        for command, path in (
                (r'cmd.exe /c "C:\Temp\job.exe --token hunter2"', r"C:\Temp\job.exe…"),
                (r'cmd.exe /c "C:\Temp\job hunter2 x.exe"', r"C:\Temp\job…"),
                (r'powershell -Command "& C:\Temp\job.ps1 -Key hunter2"', r"C:\Temp\job.ps1"),
                (r'cmd /c "C:\Temp\job.exe;hunter2"', r"C:\Temp\job.exe…"),
                (r'"C:\Temp\job.exe --token hunter2"', r"C:\Temp\job.exe…"),
                (r"C:\Temp\job --token hunter2.exe", r"C:\Temp\job…"),
                (r"""python -c "open(r'C:\Temp\a');k='hunter2'" """, r"C:\Temp\a…"),
                (r"C:\App\app hunter2 C:\Users\ana\AppData\Local\Temp\a.exe", self.TEMP + r"\a.exe"),
                (r'"C:\Temp\my job.exe" --token hunter2', r"C:\Temp\my job.exe"),
                (r'wscript.exe "C:\Temp\my job.vbs" hunter2', r"C:\Temp\my job.vbs")):
            with self.subTest(command):
                self.assertEqual(leftovers.temporary(command, self.env), path)

    def test_more_than_is_read_is_unknown(self):
        for n in range(leftovers.MAX_VERSIONS + 1):
            self.discord(version=f"app-1.0.{n}")
        result = self.look()
        self.assertEqual((result["results"]["discord"], result["unread"]), ("unknown", ["Older versions of Discord (1)"]))
        (Path(self.env["LOCALAPPDATA"]) / f"Discord/app-1.0.{leftovers.MAX_VERSIONS}/resources/app").mkdir()
        self.assertEqual(self.look()["results"]["discord"], "found")     # the newest is always read
        many = self.look(*[(f"e{n}", r"C:\Temp\a.exe") for n in range(leftovers.MAX_ENTRIES + 2)])
        self.assertEqual(len(many["items"]), leftovers.MAX_ENTRIES)
        self.assertIn("more findings, which are not listed", many["unread"][0])

    def test_temporary_folders_in_other_spellings(self):
        for command in (r"%temp%\a.exe", r"%LocalAppData%\Temp\a.exe", r"C:/Users/ana/AppData/Local/Temp/a.exe -x",
                        r"C:\Users\bob\LOCALS~1\Temp\a.exe", r"C:\Windows\Temp\a b.exe /s", r"C:\Temp\a.exe",
                        r'C:\Windows\System32\wscript.exe //B "C:\Users\ana\AppData\Local\Temp\my file.vbs"',
                        r'powershell -File C:\Users\ana\AppData\Local\Temp\a.ps1',
                        r'rundll32.exe C:\Users\ana\AppData\Local\Temp\a.dll,Start',
                        r'"cmd.exe" /c start "" "C:\Users\ana\AppData\Local\Temp\a.exe"'):
            with self.subTest(command):
                env = dict(self.env, LOCALAPPDATA=r"C:\Users\ana\AppData\Local")
                self.assertTrue(leftovers.temporary(command, env))

    def test_shortcuts_are_read_and_others_are_unknown(self):
        target = self.TEMP + r"\a.exe"
        for name, data in (("plain", link(target)), ("wide", link(target, wide=True)), ("named", link(variable=r"%TEMP%\a.exe")),
                           ("runner", link(r"C:\Windows\System32\wscript.exe", f'"{self.TEMP}\\a.vbs"')),
                           ("fine", link(r"C:\Program Files\App\app.exe", wide=True))):
            (self.start / f"{name}.lnk").write_bytes(data)
        (self.start / "desktop.ini").write_bytes(b"x")
        result = self.look()
        self.assertEqual(result["unread"], [])
        self.assertEqual([i["name"] for i in result["items"]], ["named", "plain", "runner", "wide"])
        for name, data in (("cut.lnk", link(target)[:90]), ("empty.lnk", b""), ("none.lnk", link()), ("run.vbs", b"private")):
            (self.start / name).write_bytes(data)
        unread = " ".join(self.look()["unread"])
        for name in ("cut", "empty", "none", "run.vbs starts (it was not opened)"):
            self.assertIn(name, unread)
        self.assertNotIn("private", unread)

    def test_a_shortcut_whose_program_is_gone_is_read_from_its_list_of_folders(self):
        steps = (self.TEMP + r"\a long name.exe").split("\\")
        for version in (0, 3, 7, 8, 9):
            for start in (b"\x1f\x50" + b"\0" * 16, b""):
                self.assertEqual(leftovers.shortcut(listed_link(*steps, version=version, start=start)),
                                 '"' + "\\".join(steps) + '"', version)
        (self.start / "gone.lnk").write_bytes(listed_link(*steps))
        self.assertEqual([(i["check"], i["name"]) for i in self.look()["items"]], [("temporary", "gone")])
        for other in (listed_link("C:"), listed_link(*steps[1:]), listed_link(*steps, start=b"\x74\0abc")):
            self.assertRaises(ValueError, leftovers.shortcut, other)     # no whole path: unknown, never a guess

    def test_damaged_shortcuts_never_raise_anything_else(self):
        for whole in (link(self.TEMP + r"\a.exe", "-x", wide=True, variable=r"%TEMP%\a.exe"),
                      listed_link("C:", "Temp", "a.exe"), listed_link("C:", "Temp", "a.exe", version=0)):
            for size in range(len(whole)):
                for data in (whole[:size], whole[:size] + b"\xff" + whole[size + 1:]):
                    try:
                        leftovers.shortcut(data)
                    except ValueError:
                        pass

    def test_what_cannot_be_read_is_unknown(self):
        result = self.look(unread=["Run, all accounts"])
        self.assertEqual(result["results"], dict(name="unknown", temporary="unknown", discord="absent"))
        self.assertEqual(result["unread"], ["Run, all accounts"])
        found = self.look(("WindowsSystemService", "x"), unread=["Run, all accounts"])
        self.assertEqual((found["results"]["name"], found["results"]["temporary"]), ("found", "unknown"))
        self.discord().parent.rename(Path(self.env["LOCALAPPDATA"]) / "Discord/other")
        self.assertEqual(self.look()["results"]["discord"], "unknown")
        with mock.patch.object(Path, "iterdir", side_effect=PermissionError):
            self.assertEqual(self.look()["results"], dict.fromkeys(leftovers.CHECKS, "unknown"))
        self.assertEqual(leftovers.examine({}, lambda: ([], []))["results"], dict.fromkeys(leftovers.CHECKS, "unknown"))

    def test_off_until_turned_on_and_the_choice_is_kept(self):
        look, clock = mock.Mock(return_value=self.look()), mock.Mock(return_value=1000)
        subject = leftovers.Leftovers(self.folder, look, clock)
        subject.poll()
        self.assertRaises(ValueError, subject.check)
        look.assert_not_called()
        self.assertFalse(subject.snapshot()["on"])
        subject.turn_on()
        subject.poll()
        self.assertEqual(look.call_count, 1)
        later = leftovers.Leftovers(self.folder, look, clock)
        later.poll()
        clock.return_value += leftovers.EVERY
        later.poll()
        self.assertEqual(look.call_count, 3)
        look.side_effect = RuntimeError
        later.check()
        self.assertEqual((later.snapshot()["failed"], later.snapshot()["results"]), (True, {}))
        later.turn_off()
        self.assertFalse(leftovers.Leftovers(self.folder, look, clock).on)
        (self.folder / "leftovers.json").write_text('{"on": "yes"}', encoding="ascii")
        self.assertFalse(leftovers.Leftovers(self.folder, look, clock).on)

    def test_demo_reads_nothing_and_live_reports_it(self):
        look = mock.Mock(return_value=self.look(("WindowsSystemService", r"C:\x.exe")))
        subject = desktop(self.folder, live=False)
        subject.leftovers = leftovers.Leftovers(self.folder, look)
        subject.tick()
        self.assertRaises(ValueError, subject.act, "leftovers-on", None)
        self.assertNotIn("leftovers", subject.state())
        subject.switch(True)
        subject.tick()
        look.assert_not_called()
        subject.act("leftovers-on", None)
        state = subject.state()
        self.assertEqual(state["leftovers"]["items"][0]["check"], "name")
        self.assertIn("HIGH", [f["severity"] for f in state["guardian"]["advice"]["findings"]])
        subject.act("leftovers-off", None)
        self.assertEqual(subject.state()["leftovers"]["items"], [])
        subject.release()

    def test_only_reading_calls_are_used(self):
        """The check has no way to remove, open or start anything it finds."""
        text = Path(leftovers.__file__).read_text(encoding="utf-8")
        for call in ("unlink", "rmdir", "DeleteValue", "SetValue", "CreateKey", "KEY_WRITE", "subprocess", "startfile",
                     "write_text", "write_bytes", "rename"):
            self.assertNotIn(call, text)


class MadeUpSwitch:
    def __init__(self):
        self.on = False

    def read(self):
        return self.on

    def write(self, on):
        self.on = on


class TheftLogTests(unittest.TestCase):
    NOW = 1_800_000_000

    def setUp(self):
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.tasks = self.folder / "tasks.json"
        self.clock, self.switch = mock.Mock(return_value=self.NOW), MadeUpSwitch()

    def process(self, value, code=0):
        raw = value if type(value) is bytes else json.dumps(value).encode()
        return mock.Mock(returncode=code, **{"poll.return_value": code, "communicate.return_value": (raw, None)})

    def new(self, value=None, code=0):
        self.start = mock.Mock(return_value=self.process(dict(readable=True, since=self.NOW - 7200, times=[]) if value is None else value, code))
        return theft_logs.TheftLogs(self.tasks, self.clock, self.start, self.switch)

    def leave(self, **changes):
        self.tasks.write_text(json.dumps(dict(dict(timestamp=self.NOW - 60, audit=True, readable=True, complete=True,
                                                   since=self.NOW - 86400, short=[]), **changes)), encoding="utf-8")

    def test_off_until_turned_on(self):
        self.leave()
        subject = self.new()
        subject.poll()
        self.start.assert_not_called()
        self.assertFalse(subject.snapshot()["on"])
        subject.turn_on()
        subject.poll()
        state = subject.snapshot()
        self.assertEqual((state["chrome"], state["tasks"], state["why"]), ("not seen", "not seen", ""))
        subject.poll()
        self.assertEqual(self.start.call_count, 1)
        self.clock.return_value += theft_logs.EVERY
        subject.poll()
        self.assertEqual(self.start.call_count, 2)
        self.assertTrue(self.new().on)
        subject.turn_off()
        self.assertFalse(self.new().on)
        self.assertEqual(subject.snapshot()["chrome"], "waiting")

    def test_the_monitor_follows_the_same_switch(self):
        subject = self.new()
        self.assertFalse(self.switch.on)
        subject.turn_on()
        self.assertTrue(self.switch.on)
        with mock.patch.object(self.switch, "write", side_effect=OSError):
            self.assertRaises(OSError, subject.turn_off)
        self.assertTrue(subject.snapshot()["on"])    # Never "Off" while the monitor still reads.
        subject.turn_off()
        self.assertFalse(self.switch.on)

    def test_signs_are_found(self):
        task = dict(time=self.NOW - 50, seconds=3, name="\\Made up", program="C:\\a.exe")
        self.leave(short=[task])
        subject = self.new(dict(readable=True, since=self.NOW - 99999, times=[self.NOW - 9, self.NOW - 5]))
        subject.turn_on()
        subject.poll()
        state = subject.snapshot()
        self.assertEqual((state["chrome"], state["refusals"]), ("found", [self.NOW - 5, self.NOW - 9]))
        self.assertEqual((state["tasks"], state["short"][0]["seconds"]), ("found", 3))
        self.assertEqual((state["chrome_since"], state["chrome_more"]), (self.NOW - 86400, False))

    def test_more_than_can_be_shown_is_said(self):
        self.leave(short=[dict(time=self.NOW - 50, seconds=3, name=f"T{n}", program="") for n in range(21)])
        subject = self.new(dict(readable=True, since=self.NOW - 7200, times=[self.NOW - n for n in range(51)]))
        subject.turn_on()
        subject.poll()
        state = subject.snapshot()
        self.assertEqual((len(state["refusals"]), state["chrome_more"], state["chrome_since"]), (50, True, self.NOW - 7200))
        self.assertEqual((len(state["short"]), state["why"]), (20, theft_logs.WHY["partly"]))

    def test_every_gap_is_unknown(self):
        for changes, why in ((dict(audit=False), "off"), (dict(audit=None), "unread"), (dict(readable=False), "unread"),
                             (dict(complete=False), "partly"), (dict(timestamp=self.NOW - 1300), "old"),
                             (dict(timestamp=self.NOW + 90), "old"), (dict(short=None), "missing"),
                             (dict(timestamp="now"), "missing"), (dict(since=None), "unread"),
                             (dict(short=[dict(time="x", seconds=1, name="a", program="b")]), "unread"), (dict(short=[5]), "missing")):
            with self.subTest(changes):
                self.leave(**changes)
                subject = self.new()
                subject.turn_on()
                self.assertEqual((subject.snapshot()["tasks"], subject.snapshot()["why"]), ("unknown", theft_logs.WHY[why]))
                self.assertEqual(subject.snapshot()["since"], self.NOW - 86400 if why == "partly" else None)
        self.tasks.unlink()
        self.assertEqual(self.new().snapshot()["why"], theft_logs.WHY["missing"])
        for value, code in ((b"", 0), (b"[]", 0), (dict(readable=False, since=None, times=[]), 0),
                            (dict(readable=True, since=5, times=["x"]), 0), (dict(readable=True, since=None, times=[]), 0),
                            (dict(readable=True, since=5, times=[]), 1)):
            with self.subTest(value, code=code):
                subject = self.new(value, code)
                subject.turn_on()
                subject.poll()
                self.assertEqual(subject.snapshot()["chrome"], "unknown")

    def test_a_slow_answer_is_given_up(self):
        subject = self.new()
        slow = self.start.return_value
        slow.poll.return_value = None
        subject.turn_on()
        subject.poll()
        self.assertEqual(subject.snapshot()["chrome"], "waiting")
        self.clock.return_value += 31
        subject.poll()
        slow.kill.assert_called_once()
        self.assertEqual(subject.snapshot()["chrome"], "unknown")

    def test_demo_reads_nothing_and_live_advises(self):
        self.leave(short=[dict(time=self.NOW - 50, seconds=3, name="x", program="")])
        subject = desktop(self.folder, live=False)
        subject.theft_logs = self.new()
        subject.tick()
        self.assertRaises(ValueError, subject.act, "theft-logs-on", None)
        subject.switch(True)
        subject.tick()
        self.start.assert_not_called()
        subject.act("theft-logs-on", None)
        subject.guardian.clock = self.clock
        state = subject.state()
        self.assertEqual(state["theft_logs"]["tasks"], "found")
        self.assertIn("MEDIUM", [f["severity"] for f in state["guardian"]["advice"]["findings"]])
        subject.release()


@unittest.skipUnless(NATIVE and sys.platform == "win32", "native Windows run was not requested")
class NativeTests(unittest.TestCase):
    """Reads this PC and opens Edge. It starts no capture and changes no settings."""

    def setUp(self):
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory(ignore_cleanup_errors=True)))

    def test_real_readings(self):
        subject = service.Desktop(self.folder, live=True, defender=Quiet)
        subject.start()
        self.addCleanup(subject.stop)
        deadline, state, seen = time.monotonic() + 60, {}, -1
        while time.monotonic() < deadline and len(state.get("rates", ())) < 4:
            seen, text = subject.wait(seen, 3)
            state = json.loads(text)
        # Report sizes only. Addresses and names stay on the machine.
        self.assertEqual(state["error"], "")
        self.assertGreater(state["counts"]["listening"], 0)
        self.assertGreater(state["counts"]["udp"], 0)
        self.assertTrue(state["adapters"])
        self.assertIsNotNone(state["rates"][-1][0])
        self.assertGreater(state["usage"]["memory_total"], 2 ** 30)
        self.assertIsNotNone(state["usage"]["cpu"])
        self.assertEqual(set(state["firewall"]), {"Domain", "Private", "Public"})
        self.assertTrue(any(app["found"] for app in state["apps"] if app["id"] == "git"))
        print("Native reading:", state["counts"], "adapters", len(state["adapters"]), "firewall", state["firewall"],
              "apps", [app["id"] for app in state["apps"] if app["found"]])

    def test_leftovers_check_reads_this_pc(self):
        """Counts only. What is found and where stays on the machine."""
        result = leftovers.examine()
        self.assertEqual(set(result["results"]), set(leftovers.CHECKS))
        self.assertNotIn("Startup entries in the registry", result["unread"])
        print("Leftovers check:", result["results"], "entries", result["entries"], "not read", len(result["unread"]))

    def test_chrome_log_can_be_read_as_an_ordinary_question(self):
        subject = theft_logs.TheftLogs(switch=MadeUpSwitch())
        subject.turn_on()
        deadline = time.monotonic() + 29
        while subject.snapshot()["chrome"] == "waiting" and time.monotonic() < deadline:
            time.sleep(0.5)
            subject.poll()
        print("Chrome refusals:", subject.snapshot()["chrome"], len(subject.snapshot()["refusals"]))
        self.assertIn(subject.snapshot()["chrome"], ("not seen", "found"))

    @unittest.skipUnless(os.environ.get("GITHUB_ACTIONS") == "true", "changes a setting of the app, so only on a disposable runner")
    def test_the_real_switch(self):
        switch = theft_logs.Switch()
        self.assertFalse(switch.read())
        for on in (True, False):
            switch.write(on)
            self.assertIs(switch.read(), on)

    @unittest.skipUnless(os.environ.get("GITHUB_ACTIONS") == "true", "writes an event, so only on a disposable runner")
    def test_a_made_up_chrome_event_is_found(self):
        # The runner has Chrome, and eventcreate.exe refuses a source that an installed program registered.
        window.subprocess.run([str(theft_logs.POWERSHELL), "-NoProfile", "-NonInteractive", "-Command",
                               "$ErrorActionPreference = 'Stop'; if (![Diagnostics.EventLog]::SourceExists('Chrome')) "
                               "{New-EventLog -LogName Application -Source Chrome}; Write-EventLog -LogName Application "
                               "-Source Chrome -EventId 257 -EntryType Warning -Message 'MEGALODON made-up event'"],
                              timeout=30, check=True)
        value = theft_logs.chrome_result(theft_logs.TheftLogs.launch().communicate(timeout=30)[0])
        self.assertTrue(value and value[0])

    @unittest.skipUnless(os.environ.get("GITHUB_ACTIONS") == "true", "changes a startup entry, so only on a disposable runner")
    def test_leftovers_are_found_on_a_disposable_runner(self):
        """A made-up entry and shortcut that point to a file that does not exist. Both are taken away again."""
        import winreg
        missing = str(Path(tempfile.gettempdir()) / "megalodon-made-up.exe")
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, leftovers.RUN_KEYS[0]) as key:
            winreg.SetValueEx(key, "WindowsSystemService", 0, winreg.REG_SZ, f'"{missing}" --quiet')
            self.addCleanup(lambda: winreg.DeleteValue(winreg.CreateKey(winreg.HKEY_CURRENT_USER, leftovers.RUN_KEYS[0]),
                                                       "WindowsSystemService"))
        start = Path(os.environ["APPDATA"]) / "Microsoft/Windows/Start Menu/Programs/Startup"
        made = start / "megalodon made-up.lnk"
        self.addCleanup(made.unlink, missing_ok=True)
        start.mkdir(parents=True, exist_ok=True)
        window.subprocess.run(["powershell.exe", "-NoProfile", "-Command",
                               "$l=(New-Object -ComObject WScript.Shell).CreateShortcut($env:MADE);"
                               "$l.TargetPath=$env:MISSING;$l.Save()"],
                              env=dict(os.environ, MADE=str(made), MISSING=missing), timeout=60, check=True)
        result = leftovers.examine()
        print("Leftovers check with two made-up entries:", result["results"], [i["check"] for i in result["items"]])
        self.assertEqual(result["results"]["name"], "found")
        # The shortcut is made up, so its bytes say nothing about a person.
        self.assertIn(("temporary", made.stem), [(i["check"], i["name"]) for i in result["items"]], made.read_bytes().hex())

    def test_edge_window_opens_and_closing_it_ends_the_app(self):
        self.assertIsNotNone(window.browser())
        saved = self.folder / "session.json"
        with mock.patch.object(window, "installed_folder", return_value=self.folder), \
                mock.patch.object(window.ctypes.windll.shell32, "IsUserAnAdmin", return_value=0), \
                mock.patch.object(window, "PATIENCE", 90), \
                mock.patch.object(window.subprocess, "Popen", wraps=window.subprocess.Popen) as started, \
                mock.patch.object(server.Server, "window_opened", autospec=True,
                                  side_effect=server.Server.window_opened) as opened:
            failures = []

            def run():
                try:
                    window.run(False)
                except Exception as exc:
                    failures.append(exc)
            running = Thread(target=run, daemon=True)
            running.start()
            deadline = time.monotonic() + 100
            while not opened.called and running.is_alive() and time.monotonic() < deadline:
                time.sleep(0.2)
            self.assertEqual(failures, [])
            self.assertTrue(opened.called)
            self.assertIn("--app=http://127.0.0.1:", " ".join(started.call_args_list[0].args[0]))
            # Closing: end only the Edge copy that uses this test's own profile folder.
            window.subprocess.run(["powershell.exe", "-NoProfile", "-Command",
                                   "Get-CimInstance Win32_Process -Filter \"Name='msedge.exe'\" | "
                                   f"Where-Object CommandLine -Like '*{self.folder.name}*' | "
                                   "ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }"],
                                  timeout=60, check=False)
            running.join(30)
            self.assertFalse(running.is_alive())
            self.assertFalse(saved.exists())

    @unittest.skipUnless(SHOTS, "no picture folder was given")
    def test_pictures_of_demo(self):
        """Synthetic data only, drawn by the Edge on this machine."""
        subject = service.Desktop(self.folder, live=False, defender=Quiet)
        web = server.Server(subject, self.folder / "none.ico")
        subject.start()
        self.addCleanup(subject.stop)
        Thread(target=web.serve_forever, daemon=True).start()
        self.addCleanup(web.server_close)
        self.addCleanup(web.shutdown)
        Path(SHOTS).mkdir(parents=True, exist_ok=True)
        for room in ("hud", "findings", "guardian", "setup", "help", "intel"):
            target = Path(SHOTS).resolve() / f"windows-demo-{room}.png"
            window.subprocess.run([str(window.browser()), "--headless=new", "--no-first-run", "--disable-gpu",
                                   f"--user-data-dir={self.folder / 'pictures'}", "--window-size=1480,980",
                                   "--timeout=9000", f"--screenshot={target}", f"{web.address}#{room}"],
                                  timeout=90, check=True)
            self.assertGreater(target.stat().st_size, 40000)


if __name__ == "__main__":
    unittest.main(verbosity=2)
