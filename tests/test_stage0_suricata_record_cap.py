"""Synthetic completed-EVE record cap recovery; never invoke a native analyzer."""

from contextlib import ExitStack
from hashlib import sha256
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from megalodon.offline import suricata, suricata_eve


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux completed-file reader")
class Stage0SuricataRecordCapTests(unittest.TestCase):
    def test_exact_limit_refusal_and_recovery(self):
        for terminal_newline in (True, False):
            with self.subTest(terminal_newline=terminal_newline), tempfile.TemporaryDirectory() as directory:
                self._exercise(Path(directory), terminal_newline)

    def _exercise(self, directory, terminal_newline):
        # All metadata is synthetic; no packet or production evidence is read.
        alert = {
            "timestamp": "2026-09-19T10:15:30.123456+0000",
            "event_type": "alert",
            "src_ip": "192.0.2.10",
            "src_port": 54321,
            "dest_ip": "198.51.100.20",
            "dest_port": 443,
            "proto": "TCP",
            "alert": {"action": "allowed", "gid": 1, "signature_id": 2100001, "rev": 2, "severity": 2},
        }
        rows = [alert, {**alert, "src_ip": "192.0.2.11"}]
        raw = "\n".join(json.dumps(row, separators=(",", ":")) for row in rows).encode()
        if terminal_newline:
            raw += b"\n"
        path = directory / "completed-eve.json"
        path.write_bytes(raw)
        path.chmod(0o600)
        digest = "sha256:" + sha256(raw).hexdigest()

        def read():
            return suricata_eve.read_completed_raw_eve(
                str(path), expected_digest=digest, sensor_id="sensor-a", run_id="run-a", ruleset_id="ruleset-a"
            )

        def forbidden(*_args, **_kwargs):
            self.fail("completed EVE fixture must stay offline and in-memory")

        with ExitStack() as guards:
            # Match the existing parser-fixture admission stub; not OS qualification.
            guards.enter_context(patch.object(suricata_eve, "require_unprivileged_linux"))
            for target in ("socket.socket", "socket.getaddrinfo", "subprocess.Popen", "sqlite3.connect",
                           "threading.Thread.start"):
                guards.enter_context(patch(target, side_effect=forbidden))
            # Reduce only the test-local constant, never the production bound.
            with patch.object(suricata, "MAX_RECORDS", 2):
                first = read()
                self.assertEqual(first[1]["record_count"], 2)
                self.assertEqual([item["src_ip"] for item in first[0]], ["192.0.2.10", "192.0.2.11"])
            with patch.object(suricata, "MAX_RECORDS", 1):
                for _ in range(2):
                    with self.assertRaises(suricata_eve.RawEveError) as caught:
                        read()
                    self.assertEqual(caught.exception.code, "RECORD_LIMIT")
                    self.assertEqual(path.read_bytes(), raw)
            with patch.object(suricata, "MAX_RECORDS", 2):
                self.assertEqual(read(), first)
        self.assertEqual(first[1]["action_status"], "not_attempted")
        self.assertEqual(first[1]["durable_write_status"], "not_attempted")
        self.assertEqual(path.read_bytes(), raw)
        self.assertEqual({item.name for item in directory.iterdir()}, {path.name})
