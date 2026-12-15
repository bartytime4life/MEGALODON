"""Landlock read limits: once applied, a process reads only its installation, in a child process each time."""
from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys

import pytest

from megalodon import read_confinement

ROOT = Path(__file__).resolve().parents[1]
landlock = pytest.mark.skipif(not read_confinement.abi(), reason="this kernel has no Landlock")


def child(code, *args):
    return subprocess.run([sys.executable, "-c", code, *args], cwd=ROOT, capture_output=True, text=True,
                          timeout=60, check=False)


@landlock
def test_outside_files_cannot_be_read_or_written_after_restrict(tmp_path):
    secret = tmp_path / "id_ed25519"
    secret.write_text("private")
    code = """
import json, sys
from megalodon.read_confinement import restrict
state = restrict()
out = {"state": state["state"]}
for name, act in (("read", lambda: open(sys.argv[1]).read()), ("write", lambda: open(sys.argv[2], "w"))):
    try:
        act(); out[name] = "allowed"
    except PermissionError:
        out[name] = "denied"
import decimal, email.mime.text   # imports not loaded yet still work
out["import"] = "ok"
print(json.dumps(out))
"""
    result = child(code, str(secret), str(tmp_path / "new.txt"))
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout) == {"state": "applied", "read": "denied", "write": "denied", "import": "ok"}
    assert not (tmp_path / "new.txt").exists()


@landlock
def test_artex_cli_confines_itself_and_still_answers():
    result = subprocess.run([sys.executable, "-m", "megalodon.evaluation", "artex-triage",
                             "examples/artex/findings-sample.json"], cwd=ROOT, capture_output=True, text=True,
                            timeout=60, check=False)
    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert report["process_confinement"]["state"] == "applied" and report["finding_count"] == 6


def test_in_process_callers_are_never_confined(capsys):
    from megalodon.evaluation import main
    assert main(["artex-triage", str(ROOT / "examples/artex/findings-sample.json")]) == 0
    assert "process_confinement" not in json.loads(capsys.readouterr().out)


def test_unavailable_where_there_is_no_landlock(monkeypatch):
    monkeypatch.setattr(read_confinement, "abi", lambda: 0)
    assert read_confinement.restrict() == {"mechanism": "landlock", "state": "unavailable", "abi": 0}


def test_readable_roots_hold_the_package_and_no_home_folder():
    roots = read_confinement.readable_roots()
    package = str(Path(read_confinement.__file__).resolve().parent)
    assert any(package == root or package.startswith(root + "/") for root in roots)
    assert str(Path.home().resolve()) not in roots


def test_the_launch_folder_and_home_are_never_roots(tmp_path, monkeypatch):
    monkeypatch.setattr(read_confinement.sys, "path", [str(Path.home()), "/", str(tmp_path)] + read_confinement.sys.path)
    roots = read_confinement.readable_roots()
    assert "/" not in roots and str(Path.home().resolve()) not in roots and str(tmp_path) not in roots
    assert read_confinement._too_wide("/") and read_confinement._too_wide(str(Path.home().resolve()))


@landlock
def test_launched_from_the_home_folder_home_files_stay_unreadable(tmp_path):
    home = tmp_path / "home"
    (home / ".ssh").mkdir(parents=True)
    (home / ".ssh" / "id_ed25519").write_text("private")
    code = """
import json, sys
sys.path.insert(0, sys.argv[2])
from megalodon.read_confinement import restrict
restrict()
try:
    open(sys.argv[1]).read(); print("allowed")
except PermissionError:
    print("denied")
"""
    import os
    result = subprocess.run([sys.executable, "-c", code, str(home / ".ssh" / "id_ed25519"), str(ROOT)], cwd=home,
                            env={**os.environ, "HOME": str(home), "PYTHONPATH": str(ROOT)},
                            capture_output=True, text=True, timeout=60, check=False)
    assert result.stdout.strip() == "denied", result.stderr
