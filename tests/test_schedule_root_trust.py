"""Root's units run only code that root alone can change: what another account could put in a checkout, the package,
the interpreter, what it loads at start or a folder above them would otherwise run as root. Folders are built under a
stand-in root: the test's own account is counted as root's (``TRUSTED``), and a file of another account is one it
cannot write. Nothing is run to find out what would be loaded."""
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
    """This account's files, and its group's, count as root's."""
    monkeypatch.setattr(sc, "TRUSTED", frozenset({0, ME, os.getgid()}))


@pytest.fixture
def checkout(tmp_path, mine):
    """A checkout under a folder of its own, everything writable by its owner alone. Skipped where this Python, or
    what it loads, is another account's even so."""
    if sc.untrusted([sys.executable, "-s", "-P", "-m", "megalodon"], module_file=Path(sc.__file__)):
        pytest.skip("this Python, or what it loads, is not root's alone")
    base = tmp_path / "opt"
    package = base / "megalodon" / "megalodon"
    (package / "assets").mkdir(parents=True)
    for path in (package / "__init__.py", package / "cli.py", package / "assets" / "hud.js", base / "megalodon" / "README.md"):
        path.write_text("")
    for path in (tmp_path, base, *base.rglob("*")):
        path.chmod(0o755 if path.is_dir() else 0o644)
    return base / "megalodon"


def env_launcher(folder, python=sys.executable):
    return [shutil.which("env"), f"PYTHONPATH={folder}", python, "-s", "-P", "-m", "megalodon"]


def test_root_sticky_folders_above_do_not_count(tmp_path, mine):
    """Not skipped with the checkouts: a check that wrongly counted /tmp (where these tests build them) would
    otherwise just skip them all."""
    folder = tmp_path / "a" / "b"
    folder.mkdir(parents=True)
    for path in (tmp_path, tmp_path / "a", folder):
        path.chmod(0o755)
    assert sc._foreign(folder) is None
    (tmp_path / "a").chmod(0o1777)
    assert sc._foreign(folder) is None
    (tmp_path / "a").chmod(0o777)
    assert sc._foreign(folder) == tmp_path / "a"


def test_a_link_to_nothing_below_a_folder_is_judged_by_its_folders(tmp_path, mine):
    """Not skipped either: a system library's dangling link (common in site-packages) must not count by itself."""
    folder = tmp_path / "pkg"
    folder.mkdir()
    for path in (tmp_path, folder):
        path.chmod(0o755)
    (folder / "gone.so").symlink_to(tmp_path / "nothing.so")
    assert sc._foreign_below(folder) is None
    (folder / "away.so").symlink_to(tmp_path / "open" / "nothing.so")
    (tmp_path / "open").mkdir(mode=0o777)
    (tmp_path / "open").chmod(0o777)
    assert sc._foreign_below(folder) == tmp_path / "open"


def test_every_folder_a_link_leads_through_is_judged(tmp_path, mine):
    """safe/link -> open/hop -> safe/checkout: whoever can write open/ can point hop elsewhere later."""
    safe, open_ = tmp_path / "safe", tmp_path / "open"
    checkout = safe / "checkout"
    (checkout / "megalodon").mkdir(parents=True)
    open_.mkdir()
    for path in (tmp_path, safe, checkout, checkout / "megalodon", open_):
        path.chmod(0o755)
    (open_ / "hop").symlink_to(checkout)
    (safe / "link").symlink_to(open_ / "hop")
    assert sc._foreign(safe / "link") is None
    open_.chmod(0o777)
    assert sc._foreign(safe / "link") == open_
    assert sc._foreign(safe / "link" / "megalodon") == open_, "and below it"


def test_relative_links_are_followed_from_where_they_are(tmp_path, mine):
    folder = tmp_path / "a" / "b"
    folder.mkdir(parents=True)
    (tmp_path / "open").mkdir()
    for path in (tmp_path, tmp_path / "a", folder, tmp_path / "open"):
        path.chmod(0o755)
    (folder / "up").symlink_to("../../open")
    assert sc._foreign(folder / "up") is None
    (tmp_path / "open").chmod(0o777)
    assert sc._foreign(folder / "up") == tmp_path / "open"
    (tmp_path / "a").chmod(0o777)
    assert sc._foreign(folder / "up") == tmp_path / "open", "the deepest is named"


def test_a_link_loop_is_refused(tmp_path, mine):
    tmp_path.chmod(0o755)
    (tmp_path / "one").symlink_to(tmp_path / "two")
    (tmp_path / "two").symlink_to(tmp_path / "one")
    assert sc._foreign(tmp_path / "one") is not None


def test_a_link_to_roots_sticky_folder_above_is_allowed(tmp_path, mine):
    shared = tmp_path / "shared"
    (shared / "checkout").mkdir(parents=True)
    for path in (tmp_path, shared / "checkout"):
        path.chmod(0o755)
    shared.chmod(0o1777)
    (tmp_path / "link").symlink_to(shared)
    assert sc._foreign(tmp_path / "link" / "checkout") is None
    assert sc._foreign(tmp_path / "link") == shared, "but not as the folder itself"


def test_a_checkout_only_root_can_change_is_trusted(checkout):
    assert sc.untrusted(env_launcher(checkout)) == []


@pytest.mark.parametrize("change, expected", [
    (lambda c: c.chmod(0o777), "{c}"),                                              # anyone may add json.py
    (lambda c: c.parent.chmod(0o777), "{c.parent}"),                                # or swap the checkout
    (lambda c: (c / "README.md").chmod(0o666), "{c}/README.md"),                    # anywhere in the import folder
    (lambda c: (c / "megalodon/assets/hud.js").chmod(0o646), "{c}/megalodon/assets/hud.js"),   # deep in the package
    (lambda c: (c / "megalodon/assets").chmod(0o757), "{c}/megalodon/assets"),
])
def test_what_another_account_could_change_is_named(checkout, change, expected):
    change(checkout)
    assert sc.untrusted(env_launcher(checkout)) == [expected.format(c=checkout)]


def test_a_linked_file_is_judged_by_where_it_leads(checkout, tmp_path):
    elsewhere = tmp_path / "home"
    elsewhere.mkdir()
    elsewhere.chmod(0o777)
    (elsewhere / "helper.py").write_text("")
    (checkout / "megalodon/helper.py").symlink_to(elsewhere / "helper.py")
    assert sc.untrusted(env_launcher(checkout)) == [str(elsewhere)]


def test_a_linked_folder_is_followed_into(checkout, tmp_path):
    """Root's own folder, linked in as a subpackage: what is inside it is judged too, and a loop is walked once."""
    target = tmp_path / "shared"
    target.mkdir(mode=0o755)
    (target / "mod.py").write_text("")
    (target / "mod.py").chmod(0o644)
    (target / "again").symlink_to(target)
    (checkout / "megalodon/sub").symlink_to(target)
    assert sc.untrusted(env_launcher(checkout)) == []
    (target / "mod.py").chmod(0o666)
    assert sc.untrusted(env_launcher(checkout)) == [str(target / "mod.py")]


def test_a_link_to_nothing_is_judged_by_the_folder_that_could_add_it(checkout, tmp_path):
    (checkout / "megalodon/gone.py").symlink_to(tmp_path / "opt" / "nothing.py")
    assert sc.untrusted(env_launcher(checkout)) == [], "only root could add it"
    (tmp_path / "opt").chmod(0o777)
    assert str(tmp_path / "opt") in sc.untrusted(env_launcher(checkout))


def test_a_sticky_folder_above_is_allowed_only_when_it_is_roots(checkout):
    # Like /tmp: others may add their own names there, but cannot replace root's. Its owner could.
    checkout.parent.chmod(0o1777)
    assert sc.untrusted(env_launcher(checkout)) == []
    if ME != 0:
        pytest.skip("only root can give the folder to another account and keep the checkout")
    os.chown(checkout.parent, 65534, 65534)
    assert sc.untrusted(env_launcher(checkout)) == [str(checkout.parent)], "a sticky folder of another account"


def test_the_import_folder_itself_may_not_be_sticky(checkout):
    # A name added there is imported ahead of the standard library.
    checkout.chmod(0o1777)
    assert sc.untrusted(env_launcher(checkout)) == [str(checkout)]


def test_a_group_may_write_only_where_it_is_roots(checkout, monkeypatch):
    (checkout / "megalodon/cli.py").chmod(0o664)
    assert sc.untrusted(env_launcher(checkout)) == []          # the test's own group stands in for root's
    if os.getgid() in (0, ME):
        pytest.skip("the test's group cannot be told apart from root's or its own account")
    monkeypatch.setattr(sc, "TRUSTED", frozenset({0, ME}))
    assert f"{checkout}/megalodon/cli.py" in sc.untrusted(env_launcher(checkout))


def test_something_that_cannot_be_read_is_not_trusted(checkout):
    if ME == 0:
        pytest.skip("root reads everything")
    locked = checkout / "megalodon/assets"
    locked.chmod(0)
    try:
        assert sc.untrusted(env_launcher(checkout)) == [str(locked)]
        assert sc._foreign(locked / "hud.js") == locked / "hud.js", "nor what cannot even be looked up"
    finally:
        locked.chmod(0o755)


def test_what_this_python_loads_at_start_is_judged(checkout, tmp_path, monkeypatch):
    """A folder a .pth file adds, or any other entry of this Python's path: imported from, so judged like the package.
    The folder this command was started in and its own PYTHONPATH are not where a unit's Python looks."""
    added = tmp_path / "added"
    added.mkdir(mode=0o755)
    (added / "helper.py").write_text("")
    (added / "helper.py").chmod(0o666)
    monkeypatch.setattr(sc.sys, "path", [str(added), *sys.path[1:]])
    assert sc.untrusted(env_launcher(checkout)) == [], "the first entry is the folder this command started in"
    monkeypatch.setattr(sc.sys, "path", [sys.path[0], *sys.path[1:], str(added)])
    assert sc.untrusted(env_launcher(checkout)) == [str(added / "helper.py")]
    assert sc.untrusted(env_launcher(f"{checkout}:{added}")) == [str(added / "helper.py")], "named, it is judged anyway"


def test_a_virtual_environments_settings_are_judged(checkout, tmp_path, monkeypatch):
    venv = tmp_path / "venv"
    venv.mkdir(mode=0o755)
    (venv / "pyvenv.cfg").write_text("home = /usr/bin\n")
    (venv / "pyvenv.cfg").chmod(0o644)
    monkeypatch.setattr(sc.sys, "prefix", str(venv))
    assert sc.untrusted(env_launcher(checkout)) == []
    (venv / "pyvenv.cfg").chmod(0o666)
    assert sc.untrusted(env_launcher(checkout)) == [str(venv / "pyvenv.cfg")]


def test_the_interpreter_and_env_are_judged_too(checkout, tmp_path):
    python = tmp_path / "bin" / "python3"
    python.parent.mkdir()
    python.write_text("")
    python.chmod(0o777)
    env = tmp_path / "bin" / "env"
    env.write_text("")
    env.chmod(0o777)
    assert sc.untrusted([str(env), f"PYTHONPATH={checkout}", str(python), "-s", "-P", "-m", "megalodon"]) == [str(env), str(python)]
    # One that is not there cannot be judged, so it is not trusted either.
    missing = tmp_path / "bin" / "gone" / "python3"
    assert sc.untrusted([str(env), f"PYTHONPATH={checkout}", str(missing), "-s", "-P", "-m", "megalodon"]) == [str(env), str(missing)]
    assert sc.untrusted(env_launcher(checkout.parent / "gone")) == [str(checkout.parent / "gone")]


def test_this_python_is_judged_where_it_is(checkout, tmp_path, monkeypatch):
    python = tmp_path / "opt" / "python3"
    python.write_text("")
    python.chmod(0o755)
    monkeypatch.setattr(sc.sys, "executable", str(python))
    assert sc.untrusted(env_launcher(checkout, python=str(python))) == []
    python.chmod(0o757)
    assert sc.untrusted(env_launcher(checkout, python=str(python))) == [str(python)]


def test_another_python_or_a_script_is_not_trusted_and_nothing_is_run(checkout, tmp_path):
    """What another program would load could only be learned by running it, as root: it is not run, nor trusted."""
    ran = tmp_path / "ran"
    program = tmp_path / "opt" / "megalodon-run"
    program.write_text(f"#!/bin/sh\n: > '{ran}'\n")
    program.chmod(0o755)
    assert sc.untrusted([str(program)]) == [str(program)]
    other = tmp_path / "opt" / "python3"
    shutil.copy(program, other)
    other.chmod(0o755)
    assert sc.untrusted([str(other), "-s", "-P", "-m", "megalodon"]) == [str(other)]
    assert sc.untrusted(env_launcher(checkout, python=str(other))) == [str(other)]
    assert not ran.exists()


def test_installed_it_is_the_package_this_command_runs_from(checkout):
    module = checkout / "megalodon" / "schedule.py"
    module.write_text("")
    assert sc.untrusted([sys.executable, "-s", "-P", "-m", "megalodon"], module_file=module) == []
    (checkout / "megalodon/cli.py").chmod(0o666)
    assert sc.untrusted([sys.executable, "-s", "-P", "-m", "megalodon"], module_file=module) == [f"{checkout}/megalodon/cli.py"]


def test_root_units_run_this_python_not_a_script_on_path(monkeypatch):
    monkeypatch.setattr(sc.shutil, "which", lambda name: "/usr/local/bin/megalodon" if name == "megalodon" else None)
    assert sc._launcher() == ["/usr/local/bin/megalodon"]
    assert sc._launcher(True)[-5:] == [sys.executable, "-s", "-P", "-m", "megalodon"]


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


def acl(*entries):
    """A POSIX access ACL, as the kernel keeps it: (tag, permissions, id) entries."""
    import struct
    return struct.pack("<I", 2) + b"".join(struct.pack("<HHI", tag, perm, ident) for tag, perm, ident in entries)


USER_OBJ, USER, GROUP_OBJ, GROUP, MASK, OTHER, ANY = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0xFFFFFFFF


def with_acl(path, *named, mask=6):
    """Sets an ACL with these named entries, in the order the kernel requires; skips where ACLs are not supported."""
    import errno
    entries = sorted([(USER_OBJ, 6, ANY), *named, (GROUP_OBJ, 4, ANY), (MASK, mask, ANY), (OTHER, 4, ANY)])
    try:
        os.setxattr(path, "system.posix_acl_access", acl(*entries))
    except OSError as exc:
        if exc.errno not in (errno.ENOTSUP, errno.EOPNOTSUPP):
            raise
        pytest.skip(f"no POSIX ACLs here: {exc}")


def test_an_acl_naming_another_account_that_may_write_is_seen(tmp_path, mine):
    """The mode's group bits are then the ACL's mask: rw for a root:root file that another account may write."""
    tmp_path.chmod(0o755)
    module = tmp_path / "mod.py"
    module.write_text("")
    module.chmod(0o644)
    with_acl(module, (USER, 6, 54321))
    assert sc._foreign(module) == module
    with_acl(module, (GROUP, 6, 54321))
    assert sc._foreign(module) == module
    with_acl(module, (USER, 4, 54321))
    assert sc._foreign(module) is None, "named, but only to read"
    with_acl(module, (USER, 6, ME))
    assert sc._foreign(module) is None, "root's own"
    with_acl(module, (USER, 6, 54321), mask=4)
    assert sc._foreign(module) is None, "the mask takes the write away"


def test_an_acl_that_cannot_be_understood_is_not_trusted(tmp_path, mine, monkeypatch):
    tmp_path.chmod(0o755)
    module = tmp_path / "mod.py"
    module.write_text("")
    module.chmod(0o644)
    monkeypatch.setattr(sc.os, "getxattr", lambda *a, **k: b"\x03\x00\x00\x00")
    assert sc._foreign(module) == module

    def refused(*args, **kwargs):
        raise PermissionError(13, "Permission denied")
    monkeypatch.setattr(sc.os, "getxattr", refused)
    assert sc._foreign(module) == module, "nor one that cannot be read"


def test_where_a_link_ends_is_judged_as_the_folder_itself(tmp_path, mine):
    """A link to `.` or `..` in root's sticky folder: the sticky folder is then where code is imported from."""
    shared = tmp_path / "shared"
    (shared / "sub").mkdir(parents=True)
    for path in (tmp_path, shared / "sub"):
        path.chmod(0o755)
    shared.chmod(0o1777)
    (shared / "here").symlink_to(".")
    (shared / "sub" / "up").symlink_to("..")
    assert sc._foreign(shared / "here") == shared
    assert sc._foreign(shared / "sub" / "up") == shared
    assert sc._loads_from(shared / "here")[0] == shared


def test_root_units_leave_out_roots_own_site_packages_and_start_folder(checkout):
    """-s and -P: what `untrusted` reads is then all the unit's Python loads. Without them it is not trusted."""
    assert sc.untrusted([shutil.which("env"), f"PYTHONPATH={checkout}", sys.executable, "-m", "megalodon"])
    assert sc.untrusted([shutil.which("env"), f"PYTHONPATH={checkout}", sys.executable, "-s", "-m", "megalodon"])
    assert sc.untrusted(env_launcher(checkout)) == []


def test_installed_for_root_alone_it_is_named_on_the_command(tmp_path, monkeypatch):
    """`pip install --user` as root: -s would leave it out, so its folder is named, and so judged."""
    user_site = tmp_path / "site-packages"
    monkeypatch.setattr(sc, "__file__", str(user_site / "megalodon" / "schedule.py"))
    monkeypatch.setattr(sc, "_user_site", lambda: user_site)
    monkeypatch.setattr(sc.sys, "path", ["", str(user_site), *sys.path[1:]])
    launcher = sc._launcher(True)
    assert launcher[1] == f"PYTHONPATH={user_site}" and launcher[-5:] == [sys.executable, "-s", "-P", "-m", "megalodon"]


def startup_report(tmp_path, *flags, **environment):
    """`untrusted` for root's launcher, from a Python started with these flags and this environment."""
    code = "import json; from megalodon import schedule as sc; print(json.dumps(sc.untrusted(sc._launcher(True))))"
    result = subprocess.run([sys.executable, *flags, "-c", code], cwd="/", capture_output=True, text=True, timeout=300,
                            env={"PATH": "/usr/bin:/bin", "HOME": str(tmp_path), "PYTHONPATH": str(REPO), **environment})
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


def test_roots_own_site_packages_are_neither_loaded_nor_judged(tmp_path):
    """Scheduled with -s or without: the unit runs with -s, so a user site-packages anyone may write is not loaded."""
    user_site = tmp_path / ".local" / "lib" / f"python{sys.version_info[0]}.{sys.version_info[1]}" / "site-packages"
    user_site.mkdir(parents=True)
    user_site.chmod(0o777)
    for flags in ((), ("-s",)):
        assert not [entry for entry in startup_report(tmp_path, *flags) if entry.startswith(str(tmp_path))]


@pytest.mark.parametrize("flags, environment, expected", [
    (("-S",), {}, "-S (the folders site adds cannot be read)"),
    ((), {"PYTHONHOME": sys.base_prefix}, f"PYTHONHOME={sys.base_prefix}"),
    ((), {"PYTHONPLATLIBDIR": "lib"}, "PYTHONPLATLIBDIR=lib"),
])
def test_a_start_that_would_hide_what_the_unit_loads_is_not_trusted(tmp_path, flags, environment, expected):
    assert any(entry.endswith(expected) for entry in startup_report(tmp_path, *flags, **environment))


def test_with_p_the_first_path_entry_is_judged_too(tmp_path):
    """Started with -P, the first entry of the path is no longer the folder it started in."""
    loose = tmp_path / "loose"
    loose.mkdir()
    loose.chmod(0o777)
    report = startup_report(tmp_path, "-P", PYTHONPATH=f"{loose}:{REPO}")
    assert str(loose) in report


def test_a_link_another_account_owns_is_not_trusted(tmp_path, mine):
    """In a sticky folder that account may write, the sticky bit keeps root's entries, not the link's owner out."""
    if ME != 0:
        pytest.skip("only root can give a link to another account")
    tmp_path.chmod(0o755)
    shared = tmp_path / "bin"
    shared.mkdir()
    os.chown(shared, 0, 65534)
    shared.chmod(0o1770)
    link = shared / "python3"
    link.symlink_to(sys.executable)
    assert sc._foreign(link) is None, "root's own link is judged by where it leads"
    os.lchown(link, 65534, 65534)
    assert sc._foreign(link) == link
