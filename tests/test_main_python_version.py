"""`python3 -m megalodon` on a Python older than 3.11 says so, rather than failing deep in an import."""
from __future__ import annotations

import ast
from pathlib import Path
import subprocess
import sys

MAIN = Path(__file__).resolve().parents[1] / "megalodon" / "__main__.py"
ROOT = MAIN.parents[1]


def _run(version):
    code = ("import runpy, sys; sys.version_info = %r; sys.argv = ['megalodon', '--help']; "
            "runpy.run_module('megalodon', run_name='__main__')" % (version,))
    return subprocess.run([sys.executable, "-c", code], cwd=ROOT, capture_output=True, text=True, timeout=60)


def test_an_older_python_is_told_plainly():
    result = _run((3, 10, 9, "final", 0))
    assert result.returncode == 1
    assert "megalodon needs Python 3.11 or newer; this is Python 3.10.9" in result.stderr
    assert "Traceback" not in result.stderr


def test_a_supported_python_runs_the_command_line():
    result = _run(tuple(sys.version_info))
    assert result.returncode == 0 and "usage" in result.stdout.lower()


def test_the_check_is_syntax_an_old_python_3_reads():
    ast.parse(MAIN.read_text(encoding="utf-8"), feature_version=(3, 6))
