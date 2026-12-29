"""No hardware or external applications required."""

import io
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

    def test_linux_cpu_model_filters_other_fields(self):
        for label in ("AMD Ryzen 9 9950X 16-Core Processor", "Intel(R) Core(TM) i7-3770K CPU @ 3.50GHz"):
            with patch.object(hw, "_read", return_value=f"model name\t: {label}\nSerial: private\n"):
                self.assertEqual(hw._cpu_model(), (f"First reported CPU model: {label}.", {}))
        for bad in ("Serial: private\n", "model name: AMD Ryzen 9 9950X private\n", "model name: x\n"):
            with patch.object(hw, "_read", return_value=bad), self.assertRaises(ValueError):
                hw._cpu_model()

    def test_linux_nvidia_label_is_optional_and_bounded(self):
        slot = Path("0000:01:00.0")
        with patch.object(Path, "resolve", return_value=slot):
            for model in ("RTX 5080", "RTX 2080 Ti", "RTX 5080 Laptop GPU"):
                data = f"Model:\t NVIDIA GeForce {model}\nGPU UUID: private\n".encode()
                with patch.object(Path, "open", autospec=True, return_value=io.BytesIO(data)) as opened:
                    self.assertEqual(hw._nvidia_label(Path("device")), f" GeForce {model}")
                    opened.assert_called_once_with(Path("/proc/driver/nvidia/gpus") / slot / "information", "rb")
            for data in (b"Model: NVIDIA GeForce RTX 5080 private\n", b"UUID: private\n", b"\xff"):
                with patch.object(Path, "open", return_value=io.BytesIO(data)):
                    self.assertEqual(hw._nvidia_label(Path("device")), "")
            with patch.object(Path, "open", side_effect=PermissionError):
                self.assertEqual(hw._nvidia_label(Path("device")), "")
        with patch.object(Path, "resolve", return_value=Path("unexpected")), patch.object(Path, "open") as opened:
            self.assertEqual(hw._nvidia_label(Path("device")), "")
            opened.assert_not_called()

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

        with patch.object(hw, "_read", side_effect=gpu), patch.object(hw, "_nvidia_label", return_value=""):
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
