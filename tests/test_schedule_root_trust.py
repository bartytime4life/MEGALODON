"""Root's units run only code that root alone can change: what another account could put in a checkout, the package,
the interpreter or a folder above them would otherwise run as root. Folders are built under a stand-in root: the
test's own account is counted as root's (``TRUSTED``), and a file of another account is one it cannot write."""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

import pytest

from megalodon import schedule as sc

REPO = Path(__file__).resolve().parent.parent
ME = os.getuid()


class Systemctl:
    def __init__(self):
        self.calls = []

    def __call__(self, system, *args):
        self.calls.append(args)
        return subprocess.CompletedProcess(args, 0, '', '')


@pytest.fixture
def mine(monkeypatch):
    """This account's files count as root's, and the interpreter running the tests as root's too."""
    monkeypatch.setattr(sc, "TRUSTED", frozenset({0, ME, os.getgid()}))


@pytest.fixture
def checkout(tmp_path, mine):
    """A checkout under a folder of its own, everything writable by its owner alone."""
    base = tmp_path / "opt"
    package = base / "megalodon" / "megalodon"
    (package / "assets").mkdir(parents=True)
    for path in (package / "__init__.py", package / "cli.py", package / "assets" / "hud.js", base / "megalodon" / "README.md"):
        path.write_text("")
    for path in (tmp_path, base, *base.rglob("*")):
        path.chmod(0o755 if path.is_dir() else 0o644)
    return base / "megalodon"


def env_launcher(folder, python=sys.executable):
    return [shutil.which("env"), f"PYTHONPATH={folder}", python, "-m", "megalodon"]


def interpreter_ok():
    return sc._foreign(sys.executable) is None and sc._foreign(shutil.which("env")) is None


needs_trusted_interpreter = pytest.mark.skipif(not interpreter_ok(), reason="this Python or env is not root's alone")


@needs_trusted_interpreter
def test_a_checkout_only_root_can_change_is_trusted(checkout):
    assert sc.untrusted(env_launcher(checkout)) == []


@needs_trusted_interpreter
@pytest.mark.parametrize("change, expected", [
    (lambda c: c.chmod(0o777), "{c}"),                                              # anyone may add json.py
    (lambda c: c.parent.chmod(0o777), "{c.parent}"),                                # or swap the checkout
    (lambda c: (c / "README.md").chmod(0o666), "{c}/README.md"),                    # directly in the import folder
    (lambda c: (c / "megalodon/assets/hud.js").chmod(0o646), "{c}/megalodon/assets/hud.js"),   # deep in the package
    (lambda c: (c / "megalodon/assets").chmod(0o757), "{c}/megalodon/assets"),
])
def test_what_another_account_could_change_is_named(checkout, change, expected):
    change(checkout)
    assert sc.untrusted(env_launcher(checkout)) == [expected.format(c=checkout)]


@needs_trusted_interpreter
def test_a_link_is_judged_by_where_it_leads(checkout, tmp_path):
    elsewhere = tmp_path / "home"
    elsewhere.mkdir(mode=0o777)
    elsewhere.chmod(0o777)
    (elsewhere / "helper.py").write_text("")
    (checkout / "megalodon/helper.py").symlink_to(elsewhere / "helper.py")
    assert sc.untrusted(env_launcher(checkout)) == [str(elsewhere)]


@needs_trusted_interpreter
def test_a_sticky_folder_above_is_not_held_against_it(checkout):
    # Like /tmp: others may add their own names there, but cannot replace root's.
    checkout.parent.chmod(0o1777)
    assert sc.untrusted(env_launcher(checkout)) == []
    # The import folder itself is another matter: a name added there is imported ahead of the standard library.
    checkout.chmod(0o1777)
    assert sc.untrusted(env_launcher(checkout)) == [str(checkout)]


@needs_trusted_interpreter
def test_a_group_may_write_only_where_it_is_roots(checkout, monkeypatch):
    (checkout / "megalodon/cli.py").chmod(0o664)
    assert sc.untrusted(env_launcher(checkout)) == []          # the test's own group stands in for root's
    if os.getgid() in (0, ME):
        pytest.skip("the test's group cannot be told apart from root's or its own account")
    monkeypatch.setattr(sc, "TRUSTED", frozenset({0, ME}))
    assert sc.untrusted(env_launcher(checkout)) == [f"{checkout}/megalodon/cli.py"]


@needs_trusted_interpreter
def test_something_that_cannot_be_read_is_not_trusted(checkout):
    if ME == 0:
        pytest.skip("root reads everything")
    locked = checkout / "megalodon/assets"
    locked.chmod(0)
    try:
        assert sc.untrusted(env_launcher(checkout)) == [str(locked)]
    finally:
        locked.chmod(0o755)


def test_the_interpreter_and_env_are_judged_too(checkout, tmp_path):
    python = tmp_path / "bin" / "python3"
    python.parent.mkdir()
    python.write_text("")
    python.chmod(0o777)
    env = tmp_path / "bin" / "env"
    env.write_text("")
    env.chmod(0o777)
    assert sc.untrusted([str(env), f"PYTHONPATH={checkout}", str(python), "-m", "megalodon"]) == [str(env), str(python)]
    # One that is not there cannot be judged, so it is not trusted either.
    missing = tmp_path / "bin" / "gone" / "python3"
    assert sc.untrusted([str(env), f"PYTHONPATH={checkout}", str(missing), "-m", "megalodon"]) == [str(env), str(missing)]


@needs_trusted_interpreter
def test_installed_it_is_the_package_this_command_runs_from(checkout):
    module = checkout / "megalodon" / "schedule.py"
    module.write_text("")
    assert sc.untrusted([sys.executable, "-m", "megalodon"], module_file=module) == []
    (checkout / "megalodon/cli.py").chmod(0o666)
    assert sc.untrusted([sys.executable, "-m", "megalodon"], module_file=module) == [f"{checkout}/megalodon/cli.py"]


def script(path, first_line):
    path.write_text(f"{first_line}\nimport megalodon\n")
    path.chmod(0o755)
    return path


def answering(path, package):
    """A stand-in interpreter that answers where it imports megalodon from."""
    path.write_text(f"#!/bin/sh\n: > '{path.parent}/asked'\nprintf %s '{package}/__init__.py'\n")
    path.chmod(0o755)
    return path


@pytest.mark.skipif(sc._foreign("/bin/sh") is not None, reason="/bin/sh is not root's alone")
def test_a_script_is_judged_with_its_interpreter_and_the_package_it_imports(checkout, tmp_path):
    python = answering(tmp_path / "opt" / "python3", checkout / "megalodon")
    program = script(tmp_path / "opt" / "megalodon-run", f"#!{python}")
    assert sc.untrusted([str(program)]) == []
    (checkout / "megalodon/assets/hud.js").chmod(0o666)
    assert sc.untrusted([str(program)]) == [f"{checkout}/megalodon/assets/hud.js"]
    asked = tmp_path / "opt" / "asked"
    assert asked.exists()
    asked.unlink()
    python.chmod(0o777)
    assert sc.untrusted([str(program)]) == [str(python)]
    assert not asked.exists(), "root does not run an interpreter another account can change"
    program.chmod(0o777)
    assert sc.untrusted([str(program)])[0] == str(program)


def test_a_script_without_an_interpreter_is_not_trusted(checkout, tmp_path):
    program = script(tmp_path / "opt" / "megalodon-run", "import megalodon")
    assert sc.untrusted([str(program)]) == [str(program)]


def test_an_env_first_line_finds_its_interpreter_as_systemd_would(monkeypatch, tmp_path):
    found = []
    monkeypatch.setattr(sc.shutil, "which", lambda name, path=None: found.append((name, path)) or "/usr/bin/python3")
    assert sc._shebang(script(tmp_path / "m", "#!/usr/bin/env -S PYTHONSAFEPATH=1 python3 -I")) == "/usr/bin/python3"
    assert found == [("python3", sc.SYSTEMD_PATH)]
    assert sc._shebang(script(tmp_path / "m", "#!/usr/bin/python3.12 -I")) == "/usr/bin/python3.12"


def test_a_program_named_without_a_folder_and_user_units_are_not_judged(tmp_path):
    assert sc.untrusted(["megalodon"]) == []
    plan = sc.plan(system=False, directory=tmp_path / "u", launcher=env_launcher(tmp_path))
    assert plan["untrusted"] == []


def test_plan_says_so_first_and_install_writes_and_takes_nothing(tmp_path, monkeypatch):
    # Without the stand-in: the test's files are not root's (or, as root, are made another account's).
    folder = tmp_path / "checkout"
    folder.mkdir()
    if ME == 0:
        os.chown(folder, 65534, 65534)
    plan = sc.plan(system=True, directory=tmp_path / "units", launcher=env_launcher(folder))
    assert str(folder) in plan["untrusted"]
    assert plan["note"].startswith("Nothing was written. First install from a copy only root can change: another "
                                   "account can change ") and str(folder) in plan["note"]
    taken = []
    monkeypatch.setattr(sc.subprocess, "run", lambda *a, **k: taken.append(a) or subprocess.CompletedProcess(a, 0))
    runner = Systemctl()
    with pytest.raises(sc.ScheduleError, match=r"^install from a copy only root can change: .*root's units would run as root"):
        sc.install(system=True, directory=tmp_path / "units", launcher=env_launcher(folder), runner=runner,
                   take_baselines=True)
    assert not (tmp_path / "units").exists() and runner.calls == [] and taken == []


def test_the_command_refuses_a_checkout_another_account_owns(tmp_path):
    """End to end, as the root timers on a desktop ran it: `sudo` from the user's own checkout."""
    copy = tmp_path / "checkout"
    shutil.copytree(REPO / "megalodon", copy / "megalodon", ignore=shutil.ignore_patterns("__pycache__"))
    if ME == 0:
        for path in (copy, *copy.rglob("*")):
            os.chown(path, 65534, 65534)
    units = tmp_path / "units"
    run = dict(cwd="/", capture_output=True, text=True, timeout=120,
               env=dict(os.environ, PYTHONPATH=str(copy), HOME=str(tmp_path), PATH="/usr/bin:/bin"))
    plan = subprocess.run([sys.executable, "-m", "megalodon", "schedule", "plan", "--system", "--only", "containers",
                           "--unit-dir", str(units)], **run)
    assert plan.returncode == 0, plan.stderr
    assert str(copy) in json.loads(plan.stdout)["untrusted"]
    install = subprocess.run([sys.executable, "-m", "megalodon", "schedule", "install", "--system", "--only",
                              "containers", "--unit-dir", str(units), "--yes"], **run)
    assert install.returncode == 2 and "install from a copy only root can change" in install.stderr
    assert not units.exists()
