"""Check the actual embedded shortcut without a GUI, sign-in or listener."""
from pathlib import Path
import json
import shutil
import subprocess
import sys
from unittest.mock import Mock

import pytest
from tools import macos_evaluation_open as opener

SCRIPT = Path(__file__).resolve().parents[1] / "packaging/macos/MEGALODON.command"


def test_shortcut_syntax():
    if sys.platform == "win32" or not shutil.which("bash"):
        pytest.skip("POSIX shell required")
    subprocess.run(["bash", "-n", str(SCRIPT)], check=True, timeout=5)


@pytest.mark.parametrize("decision", ["Cancel", "Open Running", "Start Sample", "unknown", "bad receipt"])
def test_finder_action(tmp_path, monkeypatch, decision):
    source = SCRIPT.read_text(encoding="utf-8").split("python -IB -c '", 1)[1].rsplit("'", 1)[0]
    assert "'" not in source
    scope = {}
    exec(compile(source.split("\ntry:\n", 1)[0], str(SCRIPT), "exec"), scope)
    root = tmp_path / "MEGALODON-Mac"
    (root / "tools").mkdir(parents=True)
    (root / "tools/macos_evaluation_open.py").touch()
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True)
    helper = dict(vars(opener), _require_environment=Mock())
    monkeypatch.setattr(scope["runpy"], "run_path", Mock(return_value=helper))
    choice = "Start Sample" if decision == "bad receipt" else decision
    sample = {"source": "sample", "status": "completed", "termination_reason": "source_exhausted",
              "processed": 0 if decision == "bad receipt" else 13}
    outcomes = [
        subprocess.CompletedProcess([], int(choice == "Cancel"), choice, "cancel (-128)"),
        subprocess.CompletedProcess([], 0, json.dumps(sample).encode()),
        subprocess.CompletedProcess([], 0),
    ]
    runner = Mock(side_effect=outcomes)
    monkeypatch.setattr(subprocess, "run", runner)
    assert scope["launch"](root) == (2 if decision in ("unknown", "bad receipt") else 0)
    calls = runner.call_args_list
    assert calls[0].args[0][:2] == ["/usr/bin/osascript", "-e"]
    if choice == "Open Running":
        assert len(calls) == 2
        assert calls[1].args[0] == ["/usr/bin/open", "http://127.0.0.1:8797/"]
    elif choice == "Start Sample":
        create, view = opener.commands(sys.executable)
        assert calls[1].args[0] == create
        if decision == "bad receipt":
            assert len(calls) == 2
        else:
            assert calls[2].args[0] == view + ["--open-browser"]
            assert "--require-sign-in" in view and "--no-auto-companions" in view
    else:
        assert len(calls) == 1
    assert list(root.iterdir()) == [root / "tools"]
