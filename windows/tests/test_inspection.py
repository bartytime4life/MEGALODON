"""Installed MEGALODON inspection tests. Real adapter access requires --live."""
from datetime import datetime, timezone
import json
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from megalodon_windows import inspection, protection
from megalodon_windows.inspection import ENGINE, ROOT, Events, command, digest, inspection_rules, BOOT_ROOT
from megalodon_windows.protection import Protection

LIVE = "--live" in sys.argv
INSTALLED = "--installed" in sys.argv or LIVE
if LIVE:
    sys.argv.remove("--live")
if "--installed" in sys.argv:
    sys.argv.remove("--installed")


def packet(text):
    """Ordinary UDP datagram in a disposable Ethernet PCAP. Never transmitted."""
    udp = struct.pack("!HHHH", 51003, 32101, 8+len(text), 0) + text
    header = struct.pack("!BBHHHBBH4s4s", 69, 0, len(udp)+20, 1, 0, 64, 17, 0,
                         socket.inet_aton("192.0.2.10"), socket.inet_aton("198.51.100.3"))
    val = sum(struct.unpack("!10H", header))
    while val > 65535:
        val = (val & 65535) + (val >> 16)
    header = header[:10] + struct.pack("!H", val ^ 65535) + header[12:]
    return bytes.fromhex("0200000000010200000000020800") + header + udp


class RepeatReviewTests(unittest.TestCase):
    """Only public documentation addresses and synthetic clocks."""
    def setUp(self):
        self.events = Events()
        self.wall = self.enterContext(mock.patch.object(inspection.time, "time"))
        self.tick = self.enterContext(mock.patch.object(inspection.time, "monotonic"))

    def at(self, second):
        self.wall.return_value = 1800000000 + second
        self.tick.return_value = second
        return datetime.fromtimestamp(self.wall.return_value, timezone.utc).isoformat()

    def alert(self, second, *, rev=20, severity=2, **changes):
        row = dict(event_type="alert", timestamp=self.at(second), src_ip="192.0.2.7",
                   dest_ip="198.51.100.9", dest_port=22, proto="TCP",
                   alert=dict(signature_id=2001219, signature="Fixture", gid=1, rev=rev, severity=severity))
        self.events.accept({**row, **changes})

    def heartbeat(self, second, drops=0, packets=None):
        self.events.accept(dict(event_type="stats", timestamp=self.at(second),
                                stats=dict(decoder=dict(pkts=second if packets is None else packets),
                                           capture=dict(kernel_drops=drops))))

    def test_retention_separation_and_no_automatic_attribution(self):
        for i in range(1000):
            self.alert(i, hostname="OMIT", app="OMIT", known=True, login=True, blocked=True)
        self.alert(1000, src_ip="192.0.2.8")
        self.alert(1001, rev=21)
        self.alert(1002, severity=1)
        for i, changes in enumerate([dict(proto="UDP"), dict(dest_port=443), dict(rev=True), dict(severity=None)]):
            self.alert(1003+i, **changes)
        groups = self.events.ssh_review(True)
        self.assertEqual([len(g["records"]) for g in groups], [244, 1, 1])
        self.assertEqual(groups[0]["records"][0][:2], (4, 1))
        self.assertEqual(self.events.alerts, 1007)
        self.assertEqual(len(self.events.rows), 250)
        self.assertNotIn("OMIT", str((groups, self.events.rows)))
        self.assertEqual(Events().ssh_review(True), [])

    def test_offset_rollback_and_missing_zone_keep_rows_without_cadence(self):
        for stamp in ["2027-01-15T09:00:00+00:00", "2027-01-15T08:00:00", "invalid", None]:
            self.events = Events()
            self.alert(0)
            self.alert(160, timestamp=stamp)
            self.heartbeat(165)
            review, = self.events.ssh_review(True)
            self.assertTrue(review["clock"])
            self.assertIsNone(review["median"])
            self.assertEqual(len(review["records"]), 2)
        self.events = Events()
        self.alert(200)
        self.alert(100)
        self.assertTrue(self.events.ssh_review(True)[0]["clock"])
        self.events = Events()
        self.alert(0)
        self.heartbeat(5)
        self.wall.return_value -= 21600
        self.assertTrue(self.events.ssh_review(True)[0]["clock"])

    def test_quiet_requires_continuity_and_is_revoked(self):
        for t in (0, 160, 320, 480):
            self.alert(t)
        for t in range(485, 976, 5):
            self.heartbeat(t)
        review, = self.events.ssh_review(True)
        self.assertEqual(review["median"], 160)
        self.assertTrue(review["regular"] and review["quiet"])
        self.assertFalse(self.events.ssh_review(False)[0]["quiet"])
        self.at(1001)
        self.assertFalse(self.events.ssh_review(True)[0]["quiet"])
        self.heartbeat(1001)
        self.assertFalse(self.events.ssh_review(True)[0]["quiet"])
        self.alert(1002)
        self.assertFalse(self.events.ssh_review(True)[0]["regular"])

    def test_drops_unknown_counts_and_counter_resets_withhold_quiet(self):
        for t in (0, 10, 20, 30):
            self.alert(t)
        for t in range(35, 106, 5):
            self.heartbeat(t)
        self.assertTrue(self.events.ssh_review(True)[0]["quiet"])
        for t, drops, packets in [(110, 1, 110), (115, None, 115), (120, 0, 0)]:
            self.heartbeat(t, drops, packets)
            self.assertFalse(self.events.ssh_review(True)[0]["quiet"])

    def test_tied_times_do_not_imply_cadence(self):
        self.alert(1)
        self.alert(1)
        self.assertIsNone(self.events.ssh_review(True)[0]["median"])
        with self.assertRaises(ValueError):
            self.alert(2, src_ip="fe80::1%untrusted")
        self.assertEqual(len(self.events.ssh), 2)

    def test_unknown_revision_withholds_quiet_even_with_healthy_stats(self):
        for t in (0, 10, 20, 30):
            self.alert(t)
        self.alert(31, rev=None)
        for t in range(35, 106, 5):
            self.heartbeat(t)
        review, = self.events.ssh_review(True)
        self.assertTrue(review["regular"])
        self.assertFalse(review["quiet"])
        self.assertEqual(len(self.events.rows), 5)


class SharedFeedReplayTests(unittest.TestCase):
    """Offline comparison only. Neither monitor reads this synthetic feed."""

    GOOD = (0, True)  # synthetic kernel drops and continuous heartbeat

    def history(self, peers=1, count=24):
        for index in range(count):
            stamp = datetime.fromtimestamp(1800000000 + 160 * index, timezone.utc)
            yield dict(event_type="alert", timestamp=stamp.isoformat(),
                       src_ip=f"192.0.2.{1 + index % peers}", dest_ip="198.51.100.9",
                       dest_port=22, proto="TCP", hostname="OMIT",
                       alert=dict(signature_id=2001219, signature="Fixture", gid=1,
                                  rev=20, severity=2))

    @staticmethod
    def receipts(history):
        # Mirror the newest-first Boot-Monitor.ps1 window. These are receipt times.
        tail = [dict(time=1800000001 + 160 * i, sid=row["alert"]["signature_id"],
                     severity=row["alert"]["severity"]) for i, row in enumerate(history)]
        return len(tail), protection.recent_groups(tail[::-1][:20], tail[-1]["time"])

    @staticmethod
    def frames(history):
        # Immutable test records. The source session and configuration are fixture labels.
        for i, row in enumerate(history):
            meta = row["alert"]
            yield (("adapter-a", "session-a", "rules-a", "config-a"), i,
                   row["timestamp"], row["src_ip"], row["dest_ip"], row["dest_port"],
                   row["proto"], meta["gid"], meta["signature_id"], meta["rev"],
                   meta["severity"], meta["signature"])

    @staticmethod
    def decode(frame):
        _, _, stamp, src, dst, port, proto, gid, sid, rev, severity, title = frame
        alert = dict(gid=gid, signature_id=sid, rev=rev, severity=severity, signature=title)
        return dict(event_type="alert", timestamp=stamp, src_ip=src, dest_ip=dst,
                    dest_port=port, proto=proto, alert=alert)

    @staticmethod
    def replay(history):
        events = Events()
        with mock.patch.object(inspection, "time") as clock:
            for i, row in enumerate(history):
                clock.time.return_value = 1800000000 + 160 * i
                clock.monotonic.return_value = 160 * i
                events.accept(row)
            return events.alerts, tuple(events.rows), events.ssh_review(False)

    def test_boot_receipts_cannot_distinguish_peer_histories(self):
        one, two = list(self.history()), list(self.history(2))
        self.assertEqual(self.receipts(one), self.receipts(two))
        total, groups = self.receipts(one)
        self.assertEqual((total, len(groups[2001219])), (24, 20))
        for history, expected in ((one, [(24, 160)]), (two, [(12, 320)] * 2)):
            direct = self.replay(history)
            frames = tuple(self.frames(history))
            self.assertNotIn("OMIT", repr(frames))
            self.assertEqual(self.replay(map(self.decode, frames)), direct)
            self.assertEqual([(len(g["records"]), g["median"]) for g in direct[2]], expected)

    def test_compare_the_whole_stream_before_window_eviction(self):
        history = list(self.history(count=252))
        frames = tuple(self.frames(history))
        # Changing the oldest severity leaves the total and last 250 rows identical.
        damaged = (frames[0][:-2] + (1, "Fixture"),) + frames[1:]
        self.assertEqual(self.replay(history), self.replay(map(self.decode, damaged)))
        self.assertEqual(self.compare(history, damaged, self.GOOD), "evidence")

    def compare(self, history, candidate, health=None):
        """Return the first difference against the independent synthetic reference."""
        if health is None:
            return "unknown"
        drops, healthy = health
        if type(drops) is not int or drops != 0 or healthy is not True or not history:
            return "unknown"
        if len(history) != len(candidate):
            return "length"
        for original, frame in zip(self.frames(history), candidate, strict=True):
            if original[0] != frame[0]:
                return "source"
            if original[1] != frame[1]:
                return "sequence"
            if original[2:] != frame[2:]:
                return "evidence"
        reference = self.replay(history)
        groups = reference[2]
        if not groups or any(group["clock"] for group in groups):
            return "unknown"
        if self.replay(map(self.decode, candidate)) != reference:
            return "projection"
        return "fixture match"

    def test_missing_changed_and_unreliable_evidence(self):
        history = list(self.history(2))
        frames = tuple(self.frames(history))
        self.assertEqual(self.compare(history, frames), "unknown")
        self.assertEqual(self.compare(history, frames, self.GOOD), "fixture match")
        self.assertEqual(self.compare(history, frames[:-1], self.GOOD), "length")
        self.assertEqual(self.compare(history, frames[1:2] + frames[1:], self.GOOD), "sequence")
        self.assertEqual(self.compare(history, frames[::-1], self.GOOD), "sequence")
        for field in range(4):
            identity = list(frames[1][0])
            identity[field] = "changed"
            changed = (tuple(identity),) + frames[1][1:]
            self.assertEqual(self.compare(history, (frames[0], changed) + frames[2:], self.GOOD), "source")
        for drops in (1, None, False):
            self.assertEqual(self.compare(history, frames, (drops, True)), "unknown")
        self.assertEqual(self.compare(history, frames, (0, False)), "unknown")
        history[2]["timestamp"] = history[0]["timestamp"]
        self.assertEqual(self.compare(history, tuple(self.frames(history)), self.GOOD), "unknown")


class InspectionTests(unittest.TestCase):
    def test_update_requires_new_validation(self):
        with tempfile.TemporaryDirectory() as temp, \
                mock.patch.object(protection, "REFRESH_SCRIPT", Path(temp) / "updater.ps1"), \
                mock.patch.object(protection, "UPDATE_STATUS", Path(temp) / "update.json"), \
                mock.patch.object(subprocess, "Popen") as launch:
            update = protection.RuleUpdate()
            update.start()
            launch.assert_not_called()
            self.assertIn("protection enabled", update.message)
            protection.REFRESH_SCRIPT.touch()
            record = dict(result="Validated", checkedUtc="2026-12-22T03:00:00Z", rules=12345, indicators=3)
            protection.UPDATE_STATUS.write_text(json.dumps(record))
            launch.return_value.poll.side_effect = [None, 0, 0, 0, 0]
            update.start()
            update.poll()
            update.start()
            launch.assert_called_once()
            command = launch.call_args.args[0][-1]
            self.assertIn("-Verb RunAs", command)
            self.assertIn("Refresh-BootRules.ps1", command)
            self.assertIn("-Manual", command)
            update.poll()
            self.assertFalse(update.succeeded, "The previous successful result must not count")
            update.start()
            protection.UPDATE_STATUS.write_bytes(b" " * 65537)
            update.poll()
            self.assertFalse(update.succeeded)
            for changed, hour in [(True, "04"), (False, "05")]:
                update.start()
                record.update(checkedUtc=f"2026-12-22T{hour}:00:00Z", changed=changed)
                protection.UPDATE_STATUS.write_text(json.dumps(record))
                update.poll()
                self.assertTrue(update.succeeded)
                self.assertIn("validated" if changed else "already current", update.message)
                self.assertIn("12,345 rules", update.message)
                self.assertIn("3 indicators", update.message)

    def test_update_errors_allow_retry(self):
        with mock.patch.object(protection, "REFRESH_SCRIPT", Path(__file__)), \
                mock.patch.object(protection, "read_update", return_value={}), \
                mock.patch.object(subprocess, "Popen") as launch:
            update = protection.RuleUpdate()
            for code, message in ((1223, "canceled"), (2, "running"), (1, "failed")):
                launch.return_value.poll.return_value = code
                update.start()
                update.poll()
                self.assertFalse(update.succeeded)
                self.assertIn(message, update.message)
                self.assertIsNone(update.process)
            launch.side_effect = OSError
            update.start()
            self.assertIn("Could not start", update.message)
            self.assertIsNone(update.process)

    def test_alert_projection(self):
        e = Events()
        e.accept(dict(event_type="alert", timestamp="2026-12-22T01:22:30.000000+0000",
                      src_ip="192.0.2.10", dest_ip="198.51.100.3", payload="OMITTED",
                      alert=dict(signature="Fixture", signature_id=7)))
        self.assertEqual(e.rows[0][1], "Alert")
        self.assertNotIn("OMITTED", str(e.rows))
        self.assertNotIn("Blocked", str(e.rows))

    def test_policy_is_not_a_block_event(self):
        p = Protection()
        p.result(dict(mode=1, ready=True, readable=True, blocked=[]))
        self.assertEqual(len(p.rows), 1)
        self.assertEqual(p.rows[0][1], "Policy")
        p.result(dict(mode=2, ready=True, readable=True, blocked=[1000]))
        self.assertIn("Audit", p.status)
        self.assertEqual(p.rows[1][1], "Blocked")
        p.result(dict(mode=1, ready=False, readable=False, blocked=[]))
        self.assertIn("check prerequisites", p.status)
        self.assertEqual(p.rows[1][1], "Unknown")

    def poll_with_addresses(self, result):
        # A running sensor started with one address. No engine or adapter is used.
        with tempfile.TemporaryDirectory(prefix="megalodon-fixture-") as temp:
            sensor = inspection.Inspector()
            process = sensor.process = mock.Mock()
            process.poll.return_value = None
            sensor.folder = Path(temp) / "session"
            sensor.folder.mkdir()
            sensor.key, sensor.started = 7, time.monotonic()
            sensor.hosts = frozenset(["192.0.2.10", "2001:db8::1"])
            with mock.patch.object(inspection, "adapter_info", side_effect=[result]):
                sensor.poll(7)
            return sensor, process

    def test_new_adapter_address_stops_inspection(self):
        for hosts in (["198.51.100.7"], ["192.0.2.10", "2001:db8::1", "2001:db8::2"]):
            sensor, process = self.poll_with_addresses(("device", hosts))
            self.assertIsNone(sensor.process)
            process.terminate.assert_called_once()
            self.assertIn("addresses changed", sensor.status)
        sensor, _ = self.poll_with_addresses(OSError("Fixture"))
        self.assertIsNone(sensor.process)
        self.assertIn("addresses unavailable", sensor.status)

    def test_known_adapter_addresses_keep_inspection_running(self):
        for hosts in (["2001:db8::1", "192.0.2.10"], ["192.0.2.10"], []):
            sensor, process = self.poll_with_addresses(("device", hosts))
            self.assertIs(sensor.process, process)
            process.terminate.assert_not_called()

    @unittest.skipUnless(INSTALLED, "requires validated installed rules")
    def test_rule_snapshot(self):
        active = inspection_rules()
        if active.is_relative_to(BOOT_ROOT):
            meta = json.loads((BOOT_ROOT / "current.json").read_text())
            self.assertEqual(meta["rulesHash"].lower(), digest(active))
            expected = meta["ruleCount"]
        else:
            meta = json.loads((ROOT / "rules.json").read_text())
            self.assertEqual(meta["sha256"], digest(active))
            expected = meta["rules"]
        with active.open("rb") as rules:
            count = 0
            for rule in rules:
                self.assertTrue(rule.startswith(b"alert "))
                count += 1
        self.assertEqual(count, expected)

    @unittest.skipUnless(INSTALLED, "requires installed Suricata")
    def test_payload_marker_and_negative_control(self):
        with tempfile.TemporaryDirectory(prefix="megalodon-fixture-") as temp:
            folder = Path(temp)
            capture = folder / "test.pcap"
            with capture.open("wb") as fp:
                fp.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
                for i, text in enumerate((b"control", b"MEGALODON-local-inspection-fixture")):
                    frame = packet(text)
                    fp.write(struct.pack("<IIII", 1760000000+i, 0, len(frame), len(frame)) + frame)
            rules = folder / "test.rules"
            rules.write_text('alert udp any any -> any 32101 (msg:"Local inspection check"; '
                             'content:"MEGALODON-local-inspection-fixture"; sid:9000001; rev:1;)\n')
            args = command(folder, rules, ["192.0.2.10"]) + ["-r", str(capture)]
            result = subprocess.run(args, cwd=ENGINE.parent, capture_output=True, timeout=45,
                                    creationflags=subprocess.CREATE_NO_WINDOW)
            self.assertEqual(result.returncode, 0, result.stderr[:350])
            out = folder / "sensor.json"
            e = Events()
            e.consume(out)
            e.consume(out)
            self.assertEqual(e.packets, 2)
            self.assertEqual(e.alerts, 1)
            self.assertEqual(e.rows[0][2], "SID 9000001")
            self.assertNotIn(b"MEGALODON-local-inspection-fixture", out.read_bytes())
            for line in out.read_bytes().splitlines():
                rec = json.loads(line)
                self.assertIn(rec["event_type"], ("alert", "stats"))
                self.assertFalse(set(rec) & {"payload", "payload_printable", "packet", "http", "dns", "tls"})

    @unittest.skipUnless(LIVE, "requires local Npcap approval")
    def test_live_and_cleanup(self):
        from megalodon_windows.ui import Monitor, tk
        win = tk.Tk()
        win.withdraw()
        app = Monitor(win, ROOT.parent / "windows", live=True)
        errors = []
        win.report_callback_exception = lambda typ, val, tb: errors.append(typ.__name__)
        try:
            app.toggle_inspection()
            sensor = app.sensor
            proc, session = sensor.process, sensor.folder
            self.assertIsNotNone(proc)
            self.assertEqual(app.tab, "Protection")
            deadline = time.monotonic()+70
            while time.monotonic()<deadline and sensor.process and not errors:
                win.update()
                if sensor.events.packets and app.defender.rows:
                    break
                time.sleep(0.1)
            self.assertFalse(errors)
            print("Sensor:",sensor.status, "Defender mode:",app.defender.status,
                  "Defender block events (24h, capped at 50):",sum(r[1]=="Blocked" for r in app.defender.rows))
            self.assertTrue(sensor.events.packets)
            self.assertTrue(app.defender.status.endswith("Block"))
            self.assertGreaterEqual(len(app.table.get_children()),1)
            app.switch(False)
            self.assertIsNotNone(proc.poll())
            self.assertFalse(session.exists())
            self.assertIsNone(app.timer)
            self.assertIsNone(app.sensor.process)
        finally:
            app.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
