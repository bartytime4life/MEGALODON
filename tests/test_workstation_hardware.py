"""No hardware or external applications required."""

import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from tools import workstation_hardware as hw


class BaselineTests(unittest.TestCase):
    def test_command_presence_does_not_execute(self):
        with tempfile.TemporaryDirectory() as d, patch.dict(os.environ, PATH=d):
            candidate = Path(d) / ("ollama.exe" if os.name == "nt" else "ollama")
            candidate.write_bytes(b"invalid")
            candidate.chmod(0o700)
            with patch.object(hw.sys, "platform", "darwin"):
                result = hw.run(Path(d))
            self.assertNotIn(d, json.dumps(result))
            self.assertEqual(result[1]["metrics"]["resolved_commands"], 1)
            self.assertEqual(result[-1]["state"], "SKIP")

    def test_linux_samples(self):
        def read(path):
            return {"vendor": "0x10de", "device": "0x1234", "gpu_busy_percent": "12"}[path.name]

        with patch.object(hw, "_read", side_effect=["cpu 1 0 1 0 0 0 0 0 0 0",
                                                   "cpu 3 0 2 6 1 0 0 0 2 0"]), patch.object(hw.time, "sleep"):
            self.assertEqual(hw._cpu()["busy_pct"], 30)
        with patch.object(hw, "_read", return_value="MemTotal: 4 kB\nMemAvailable: 2 kB\nSwapTotal: 2 kB\nSwapFree: 1 kB"):
            self.assertEqual(hw._memory()["swap_used_kib"], 1)

        def gpu(path):
            if "card1" not in path.parts or path.name.startswith("mem_"):
                raise FileNotFoundError
            return read(path)

        with patch.object(hw, "_read", side_effect=gpu):
            detail, metrics = hw._gpu()
            self.assertIn("NVIDIA", detail)
            self.assertEqual(metrics, {"card1_gpu_busy_percent": 12})

    def test_unavailable_counters(self):
        with patch.object(hw.sys, "platform", "linux"), patch.object(hw, "_read", return_value="private"), \
                patch.dict(os.environ, PATH="a" * 32769), patch.object(hw.shutil, "disk_usage", side_effect=OSError):
            rows = hw.run(Path("."))
        self.assertNotIn("private", json.dumps(rows))
        for row in rows[:2] + rows[-3:]:
            self.assertEqual(row["state"], "SKIP")
