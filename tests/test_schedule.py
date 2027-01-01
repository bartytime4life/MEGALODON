"""Scheduling: a plan first, units only with --yes, and only MEGALODON's units are ever removed."""
from __future__ import annotations

import json
from pathlib import Path
import shutil
import subprocess

import pytest

from megalodon import schedule as sc


class Systemctl:
    def __init__(self, code=0):
        self.calls, self.code = [], code

    def __call__(self, system, *args):
        self.calls.append((system, args))
        return subprocess.CompletedProcess(["systemctl", *args], self.code, "", "" if not self.code else "no bus")


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    (tmp_path / "home/.config/megalodon").mkdir(parents=True)
    (tmp_path / "home/.config/megalodon/settings.toml").write_text("")      # alerts read, and none configured
    return tmp_path / "home"


def baselines(home, *names):
    for name in names:
        (home / ".config/megalodon" / name).write_text("{}")


def test_the_plan_lists_jobs_missing_baselines_and_cron_lines(home, tmp_path):
    baselines(home, "persistence.json")
    result = sc.plan(system=False, directory=tmp_path / "units", launcher=["/usr/bin/megalodon"])
    jobs = {row["job"]: row for row in result["jobs"]}
    assert "ancestry" not in jobs and {s["job"] for s in result["skipped"]} == {"access", "keys", "ancestry", "ebpf", "containers", "enforce", "commands",
                                                                        "container-escapes", "tpm", "assets", "recovery", "malware",
                                                                        "extensions", "guardian-notify"}, \
        "the live ancestry and container escape watches, the eBPF, container, TPM, root access and key checks and enforcement need root; "\
        "the asset, recovery, extensions and malware checks wait for the files that opt in to them"
    assert jobs["persistence"]["baseline"] is None
    assert jobs["listeners"]["baseline"] == "/usr/bin/megalodon listeners baseline"
    assert jobs["rootkit"]["command"] == "/usr/bin/megalodon rootkit check --skip-ports --alert"
    assert jobs["binaries"]["cron"] == "17 3 * * * /usr/bin/megalodon binaries check --alert"
    assert not (tmp_path / "units").exists(), "plan writes nothing"
    system = {row["job"]: row for row in sc.plan(system=True, directory=tmp_path / "u2", launcher=["m"])["jobs"]}
    assert system["ancestry"]["every"] == "always running"


def test_install_refuses_missing_baselines_then_writes_and_enables(home, tmp_path):
    folder, systemctl = tmp_path / "units", Systemctl()
    with pytest.raises(sc.ScheduleError, match="missing baselines for persistence"):
        sc.install(system=False, only=["persistence"], directory=folder, launcher=["m"], runner=systemctl)
    assert systemctl.calls == [] and not folder.exists()
    baselines(home, "persistence.json")
    result = sc.install(system=False, only=["persistence", "rootkit"], directory=folder, launcher=["/x/megalodon"],
                        runner=systemctl)
    assert result["ok"] and result["enabled"] == ["megalodon-persistence.timer", "megalodon-rootkit.timer"]
    assert systemctl.calls == [(False, ("daemon-reload",)),
                               (False, ("enable", "megalodon-persistence.timer", "megalodon-rootkit.timer")),
                               (False, ("start", "megalodon-persistence.timer", "megalodon-rootkit.timer"))]
    service = (folder / "megalodon-persistence.service").read_text()
    assert sc.MARKER in service and "ExecStart=/x/megalodon persistence check --alert" in service
    assert "SuccessExitStatus=1" in service and "NoNewPrivileges=yes" in service
    assert "OnCalendar=*:0/15" in (folder / "megalodon-persistence.timer").read_text()


@pytest.mark.parametrize("name, every, cron", [("listeners", "*:0/10", "*/10 * * * *"),
                                               ("webroot", "*:0/15", "*/15 * * * *")])
def test_the_live_watches_run_all_the_time_and_replace_their_old_timers(home, tmp_path, name, every, cron):
    job = next(j for j in sc.JOBS if j.name == name)
    assert job.calendar is None and job.command == (name, "watch", "--alert")
    folder, systemctl = tmp_path / "units", Systemctl()
    folder.mkdir()
    (folder / f"megalodon-{name}.timer").write_text(sc.MARKER + f"\n[Timer]\nOnCalendar={every}\n")
    baselines(home, f"{name}.json")
    result = sc.install(system=False, only=[name], directory=folder, launcher=["/x/megalodon"], runner=systemctl)
    assert result["retired"] == [str(folder / f"megalodon-{name}.timer")]
    assert not (folder / f"megalodon-{name}.timer").exists() and result["enabled"] == [f"megalodon-{name}.service"]
    service = (folder / f"megalodon-{name}.service").read_text()
    assert f"ExecStart=/x/megalodon {name} watch --alert" in service and "Restart=on-failure" in service
    # Without systemd there is no service to keep running: the crontab line runs the check, as before.
    row = next(r for r in sc.plan(system=False, only=[name], directory=folder, launcher=["/x/megalodon"])["jobs"])
    assert row["cron"] == f"{cron} /x/megalodon {name} check --alert"


def test_a_unit_that_is_not_ours_is_never_overwritten_or_removed(home, tmp_path):
    folder = tmp_path / "units"
    folder.mkdir()
    (folder / "megalodon-rootkit.service").write_text("[Service]\nExecStart=/usr/local/bin/my-own\n")
    with pytest.raises(sc.ScheduleError, match="not MEGALODON's"):
        sc.install(system=False, only=["rootkit"], directory=folder, launcher=["m"], runner=Systemctl())
    (folder / "megalodon-other.service").write_text("[Service]\nExecStart=/bin/true\n")
    baselines(home, "persistence.json")
    sc.install(system=False, only=["persistence"], directory=folder, launcher=["m"], runner=Systemctl())
    systemctl = Systemctl()
    result = sc.remove(system=False, directory=folder, runner=systemctl)
    assert sorted(Path(p).name for p in result["removed"]) == ["megalodon-persistence.service",
                                                              "megalodon-persistence.timer"]
    assert systemctl.calls[0] == (False, ("disable", "--now", "megalodon-persistence.timer"))
    assert sorted(p.name for p in folder.iterdir()) == ["megalodon-other.service", "megalodon-rootkit.service"]


def test_a_long_running_watch_is_a_restarting_service(tmp_path):
    files = sc.units(next(j for j in sc.JOBS if j.name == "ancestry"), ["m"], True)
    assert list(files) == ["megalodon-ancestry.service"]
    text = files["megalodon-ancestry.service"]
    assert "Restart=on-failure" in text and "WantedBy=multi-user.target" in text and "Type=oneshot" not in text


def test_cli_needs_yes_and_reports_failures(home, tmp_path, capsys, monkeypatch):
    from megalodon.cli import main

    def code(*argv):
        with pytest.raises(SystemExit) as exit_:
            main(list(argv))
        return exit_.value.code
    assert code("schedule", "plan", "--user", "--unit-dir", str(tmp_path / "u")) == 0
    assert json.loads(capsys.readouterr().out)["scope"] == "user"
    assert code("schedule", "install", "--user", "--unit-dir", str(tmp_path / "u"), "--only", "rootkit") == 2
    assert "--yes" in capsys.readouterr().err and not (tmp_path / "u").exists()
    monkeypatch.setattr(sc, "_systemctl", Systemctl(code=1))
    assert code("schedule", "install", "--user", "--yes", "--unit-dir", str(tmp_path / "u"), "--only", "rootkit") == 1
    assert json.loads(capsys.readouterr().out)["errors"] == ["no bus", "no bus", "no bus"]
    assert code("schedule", "plan", "--only", "nothing") == 2


@pytest.mark.parametrize("name, cron", [("devices", "*/5 * * * *"), ("ancestry", "*/5 * * * *"),
                                        ("credentials", "*/5 * * * *"), ("egress", "*/5 * * * *"),
                                        ("listeners", "*/10 * * * *"), ("webroot", "*/15 * * * *")])
def test_without_systemd_each_live_watch_with_a_check_runs_it_from_crontab(tmp_path, name, cron):
    rows = {r["job"]: r for r in sc.plan(system=True, directory=tmp_path / "units", launcher=["/x/megalodon"])["jobs"]}
    job = next(j for j in sc.JOBS if j.name == name)
    assert job.calendar is None and job.command[1] == "watch", "with systemd, the watch runs all the time"
    assert rows[name]["cron"] == f"{cron} /x/megalodon {name} check --alert"


def test_a_watch_with_no_check_has_no_crontab_line(tmp_path):
    rows = {r["job"]: r for r in sc.plan(system=True, directory=tmp_path / "units", launcher=["m"])["jobs"]}
    assert rows["ransomware"]["cron"] is None and rows["commands"]["cron"] is None, "no one-shot check to run instead"


def _service(name, system=True):
    return sc.units(next(j for j in sc.JOBS if j.name == name), ["m"], system)[f"megalodon-{name}.service"]


@pytest.mark.parametrize("name, command", [
    ("ancestry", "m ancestry watch --alert --respond --trace-execs"),
    ("commands", "m commands record --trace-execs"),
    ("credentials", "m credentials watch --alert --respond --trace-execs"),
    # A connection too short for a scan, named by its program: a dropped tool is OUTBOUND_FROM_TEMPORARY.
    ("egress", "m egress watch --alert --respond --trace-connects"),
])
def test_the_watches_that_go_on_without_ebpf_trace_execs(name, command):
    # Each takes started programs from the kernel's record where eBPF loads, and the process events where not.
    service = _service(name)
    assert f"ExecStart={command}" in service
    assert "LimitMEMLOCK=64M" in service, "before Linux 5.11 the 8 MiB ring buffer counts against it"


def test_a_user_unit_does_not_raise_the_locked_memory_limit():
    # A user unit cannot raise it, and fails to start if it asks; without root there is no eBPF anyway.
    assert "--trace-execs" in _service("credentials", system=False)
    assert "LimitMEMLOCK" not in _service("credentials", system=False)


def test_the_container_escape_watch_runs_as_root_where_ebpf_can_run(tmp_path, monkeypatch):
    monkeypatch.setattr(sc, "ebpf_missing", lambda: None)
    rows = {r["job"]: r for r in sc.plan(system=True, directory=tmp_path / "units", launcher=["m"])["jobs"]}
    row = rows["container-escapes"]
    assert (row["command"], row["every"], row["cron"]) == ("m containers watch --alert --respond", "always running",
                                                           None), "without systemd, the containers check covers it"
    service = _service("container-escapes")
    # Restarted like the other watches: its exit 2 is also a settings error, which a later fix clears.
    assert "Restart=on-failure" in service and "LimitMEMLOCK=64M" in service
    assert "ReadWritePaths=/etc" in service, "its enforcement run writes what the enforce job writes"


def test_where_ebpf_cannot_run_the_container_escape_watch_is_left_out(home, tmp_path, monkeypatch):
    # Installed, it would stop at once and the tamper check would report it stopped every 15 minutes.
    monkeypatch.setattr(sc, "ebpf_missing", lambda: "the kernel has no type information (/sys/kernel/btf/vmlinux)")
    result = sc.plan(system=True, directory=tmp_path / "units", launcher=["m"])
    assert "container-escapes" not in {r["job"] for r in result["jobs"]}
    assert {"job": "container-escapes",
            "reason": "needs eBPF: the kernel has no type information (/sys/kernel/btf/vmlinux)"} in result["skipped"]
    assert {"ancestry", "commands", "credentials"} <= {r["job"] for r in result["jobs"]}, "these go on without it"
    folder = tmp_path / "units"
    result = sc.install(system=True, only=["container-escapes", "rootkit"], directory=folder, launcher=["m"],
                        runner=Systemctl())
    assert result["enabled"] == ["megalodon-rootkit.timer"]
    assert not (folder / "megalodon-container-escapes.service").exists()


@pytest.mark.parametrize("machine, release, btf, reason", [
    ("x86_64", "6.18.4", True, None),
    ("aarch64", "5.8.0-63-generic", True, None),
    ("riscv64", "6.1.0", True, "eBPF tracing supports x86-64 and arm64, not riscv64"),
    ("aarch64/32", "6.12.25+rpt-rpi-v8", True,
     "eBPF tracing supports x86-64 and arm64, not arm (a 32-bit Python on an aarch64 kernel)"),
    ("x86_64/32", "6.1.0", True,
     "eBPF tracing supports x86-64 and arm64, not i386 (a 32-bit Python on an x86_64 kernel)"),
    ("x86_64", "6.1.0", False, "the kernel has no type information (/sys/kernel/btf/vmlinux)"),
    ("x86_64", "5.4.0-150-generic", True, "BPF ring buffers need Linux 5.8 or later, not 5.4.0-150-generic"),
    ("x86_64", "5.4-rc7", True, "BPF ring buffers need Linux 5.8 or later, not 5.4-rc7"),
    ("x86_64", "custom", True, None),                 # a version it cannot read: the watch itself will say
])
def test_what_ebpf_needs_is_seen_without_loading_it(monkeypatch, machine, release, btf, reason):
    import platform
    from megalodon import connect_trace
    import struct
    machine, _, bits = machine.partition("/")       # /32: a 32-bit Python on that kernel
    calcsize = struct.calcsize
    monkeypatch.setattr(struct, "calcsize", lambda form: int(bits or 64) // 8 if form == "P" else calcsize(form))
    monkeypatch.setattr(platform, "machine", lambda: machine)
    monkeypatch.setattr(platform, "release", lambda: release)
    real = sc.os.path.exists
    monkeypatch.setattr(sc.os.path, "exists", lambda path: btf if path == connect_trace.BTF_PATH else real(path))
    assert sc.ebpf_missing() == reason


# ------------------------------------------------- the program a timer runs, from a source checkout

def test_an_installed_megalodon_is_run_by_name(monkeypatch):
    monkeypatch.setattr(sc.shutil, "which", lambda name: "/usr/local/bin/megalodon" if name == "megalodon" else None)
    assert sc._launcher() == ["/usr/local/bin/megalodon"]


def test_a_checkout_found_only_from_the_folder_typed_in_is_named(tmp_path):
    """`python3 -m megalodon` from the checkout: only the first `sys.path` entry, the current folder, holds it."""
    module = tmp_path / "MEGALODON" / "megalodon" / "schedule.py"
    assert sc._source_root(module, [str(tmp_path / "MEGALODON"), "/usr/lib/python3.14"]) == str(tmp_path / "MEGALODON")
    assert sc._source_root(module, ["", "/usr/lib/python3.14"]) == str(tmp_path / "MEGALODON")


def test_an_installed_or_path_set_package_is_not_named(tmp_path):
    installed = tmp_path / "site-packages" / "megalodon" / "schedule.py"
    assert sc._source_root(installed, ["", "/usr/lib/python3.14", str(tmp_path / "site-packages")]) is None
    editable = tmp_path / "MEGALODON" / "megalodon" / "schedule.py"            # a .pth file adds it
    assert sc._source_root(editable, [str(tmp_path), str(tmp_path / "MEGALODON")]) is None
    assert sc._source_root(editable, [str(tmp_path), str(tmp_path / "MEGALODON"), str(tmp_path / "other")],
                           str(tmp_path / "other")) is None, "a PYTHONPATH naming another folder changes nothing"


def test_a_checkout_found_through_the_pythonpath_it_was_given_is_named(tmp_path):
    """`sudo /usr/bin/env PYTHONPATH=checkout python3 -m megalodon schedule …` from another folder: the checkout is
    importable there only through that variable, which neither systemd nor cron passes on to a timer."""
    checkout = tmp_path / "MEGALODON"
    module = checkout / "megalodon" / "schedule.py"
    path = ["/", str(checkout), "/usr/lib/python3.14", "/usr/lib/python3/dist-packages"]
    assert sc._source_root(module, path, str(checkout)) == str(checkout)
    assert sc._source_root(module, path, f":{tmp_path / 'x'}:{checkout}/:") == str(checkout)
    (tmp_path / "link").symlink_to(checkout)
    assert sc._source_root(module, [*path[:1], str(tmp_path / "link"), *path[2:]], str(tmp_path / "link")) == \
        str(checkout)


def test_the_launcher_planned_through_a_pythonpath_runs_without_it(tmp_path):
    """Live: `plan` run from another folder with only PYTHONPATH naming the checkout, then that launcher run as a
    unit runs it, from another folder with a bare environment."""
    checkout = Path(sc.__file__).resolve().parents[1]
    bare = {"PATH": "/usr/bin:/bin"}
    if subprocess.run([sc.sys.executable, "-c", "import megalodon"], cwd=tmp_path, env=bare,
                      capture_output=True).returncode == 0:
        pytest.skip("megalodon is installed for this Python, so a launcher need not name the checkout")
    planned = subprocess.run([sc.sys.executable, "-c", "import json; from megalodon import schedule;"
                              "print(json.dumps(schedule._launcher()))"],
                             cwd=tmp_path, env={**bare, "PYTHONPATH": str(checkout)},
                             capture_output=True, text=True, timeout=60)
    assert planned.returncode == 0, planned.stderr
    launcher = json.loads(planned.stdout)
    assert launcher[1:] == [f"PYTHONPATH={checkout}", sc.sys.executable, "-m", "megalodon"], launcher
    result = subprocess.run([*launcher, "--version"], cwd=tmp_path, env=bare, capture_output=True, text=True,
                            timeout=60)
    assert result.returncode == 0 and result.stdout.startswith("megalodon "), result.stderr


def test_the_launcher_from_a_checkout_runs_from_any_folder(monkeypatch, tmp_path):
    """The command a timer would run, from another folder with a bare environment, as systemd and cron run it."""
    monkeypatch.setattr(sc.shutil, "which", lambda name: None if name == "megalodon" else "/usr/bin/env")
    monkeypatch.setattr(sc.sys, "path", ["", *[p for p in sc.sys.path[1:]
                                              if Path(p or ".").resolve() != Path(sc.__file__).resolve().parents[1]]])
    launcher = sc._launcher()
    assert launcher[:2] == ["/usr/bin/env", f"PYTHONPATH={Path(sc.__file__).resolve().parents[1]}"]
    result = subprocess.run([*launcher, "--version"], cwd=tmp_path, env={"PATH": "/usr/bin:/bin"},
                            capture_output=True, text=True, timeout=60)
    assert result.returncode == 0 and result.stdout.startswith("megalodon "), result.stderr
    unit = sc.units(sc.JOBS[0], launcher, False)
    service = next(text for name, text in unit.items() if name.endswith(".service"))
    assert f"ExecStart=/usr/bin/env PYTHONPATH={Path(sc.__file__).resolve().parents[1]} " in service


def test_a_jobs_setup_is_printed_with_the_jobs_own_program(home, tmp_path):
    """`megalodon heartbeat init …` is no command where megalodon is not installed: the plan prints the setup with
    the same program as the job."""
    launcher = ["/usr/bin/env", "PYTHONPATH=/home/owner/MEGALODON", "/usr/bin/python3", "-m", "megalodon"]
    rows = {r["job"]: r for r in sc.plan(system=False, directory=tmp_path / "units", launcher=launcher)["jobs"]}
    prefix = "/usr/bin/env PYTHONPATH=/home/owner/MEGALODON /usr/bin/python3 -m megalodon "
    assert rows["heartbeat"]["baseline"] == prefix + "heartbeat init --url https://your-monitor.example/ping"
    assert rows["egress"]["baseline"] == prefix + "egress learn --minutes 60"
    assert all(row["baseline"].startswith(prefix) for row in rows.values() if row["baseline"]), rows
    result = sc.plan(system=False, directory=tmp_path / "units", launcher=launcher)
    assert f"`{prefix}schedule install --yes`" in result["note"]
    assert all(f"`sudo {prefix}schedule plan`" in row["reason"] for row in result["skipped"]
               if row["reason"].startswith("needs root")), result["skipped"]


def test_every_printed_command_reads_back_as_the_launcher_from_a_path_with_spaces(home, tmp_path):
    """A checkout whose path has a space: each command the plan prints, split as a shell splits it, is the launcher
    and the job's own arguments."""
    import shlex
    launcher = ["/usr/bin/env", "PYTHONPATH=/tmp/MEGALODON checkout", "/usr/bin/python3", "-m", "megalodon"]
    result = sc.plan(system=False, directory=tmp_path / "units", launcher=launcher)
    jobs = {job.name: job for job in sc.JOBS}
    for row in result["jobs"]:
        assert shlex.split(row["command"]) == [*launcher, *jobs[row["job"]].command]
        if row["baseline"]:
            assert shlex.split(row["baseline"])[:len(launcher)] == launcher, row["baseline"]
        if row["cron"]:
            assert shlex.split(row["cron"])[5:5 + len(launcher)] == launcher, row["cron"]
    assert any(jobs[row["job"]].baseline and row["baseline"] for row in result["jobs"]), "a baseline command was checked"


ODD_CHECKOUT = ["/usr/bin/env", "PYTHONPATH=/tmp/MEG%Q $HOME a\\b 'q' 50%", "/usr/bin/python3", "-m", "megalodon"]


def _as_systemd_reads(exec_start):
    """An `ExecStart` value split as systemd.service(5) reads it: `%%` is a percent sign and any other `%` a
    specifier, `\\` escapes are read inside quotes as well, and in the arguments after the program `$$` is a dollar
    sign where `$` names a variable; the program's own path is not expanded."""
    import re
    import shlex
    assert not re.search(r"(?<!%)%(?:%%)*(?!%)", exec_start), f"a bare % is a specifier: {exec_start}"
    words = shlex.split(exec_start.replace("%%", "%"))
    assert all(re.fullmatch(r"(?:[^\\]|\\\\)*", word) for word in words), f"a lone \\ is an escape: {exec_start}"
    words = [word.replace("\\\\", "\\") for word in words]
    assert not any(re.search(r"(?<!\$)\$(?:\$\$)*(?!\$)", word) for word in words[1:]), \
        f"a bare $ is a variable: {exec_start}"
    return [words[0], *(word.replace("$$", "$") for word in words[1:])]


def test_a_units_command_from_a_checkout_with_percent_dollar_or_backslash_runs_the_launcher(tmp_path):
    """systemd expands `%`, `$` and `\\` in `ExecStart`, inside quotes too, where a shell does not: in the unit each
    stands for itself, and the command `plan` prints for a shell is left as a shell reads it."""
    import shlex
    for job in sc.JOBS:
        service = sc.units(job, ODD_CHECKOUT, True)[f"{sc.PREFIX}{job.name}.service"]
        exec_start = next(line for line in service.splitlines() if line.startswith("ExecStart="))
        assert _as_systemd_reads(exec_start[len("ExecStart="):]) == [*ODD_CHECKOUT, *job.command], exec_start
    row = next(r for r in sc.plan(system=True, directory=tmp_path, launcher=ODD_CHECKOUT)["jobs"]
               if r["job"] == "respond")
    assert shlex.split(row["command"]) == [*ODD_CHECKOUT, "respond", "run"]


def test_a_crontab_line_from_a_checkout_with_a_percent_runs_the_launcher(tmp_path):
    """cron ends a command at a bare `%` (the rest becomes its input) before a shell reads any quote: each is
    written `\\%`, which cron reads as a percent sign."""
    import re
    import shlex
    jobs = {job.name: job for job in sc.JOBS}
    rows = [r for r in sc.plan(system=True, directory=tmp_path, launcher=ODD_CHECKOUT)["jobs"] if r["cron"]]
    assert rows
    for row in rows:
        command = row["cron"].split(" ", 5)[5]
        assert not re.search(r"(?<!\\)%", command), f"cron would end the command at a bare %: {command}"
        job = jobs[row["job"]]
        assert shlex.split(command.replace("\\%", "%")) == [*ODD_CHECKOUT, *(job.cron_command or job.command)]


@pytest.mark.skipif(shutil.which("systemd-analyze") is None, reason="systemd-analyze is not installed")
def test_systemd_loads_every_unit_from_a_checkout_with_percent_dollar_or_backslash(tmp_path):
    """Live: `systemd-analyze verify` reads each unit, resolving its specifiers and escapes as systemd would."""
    for job in sc.JOBS:
        for name, text in sc.units(job, ODD_CHECKOUT, True).items():
            (tmp_path / name).write_text(text)
    services = sorted(str(path) for path in tmp_path.glob("*.service"))
    result = subprocess.run(["systemd-analyze", "verify", "--man=no", *services], capture_output=True, text=True,
                            timeout=120, check=False)
    complaints = [line for line in (result.stdout + result.stderr).splitlines()
                  if str(tmp_path) in line or "specifier" in line or "escape" in line or "bad unit" in line]
    assert result.returncode == 0 and not complaints, result.stdout + result.stderr


def test_an_installed_program_whose_path_has_a_dollar_is_named_as_it_is(tmp_path):
    """systemd expands `$` in a command's arguments but not in the program's own path: an installed `megalodon` in a
    folder with `$` (or `%`) in its name keeps its single `$` in `ExecStart`."""
    program = "/opt/tools$local/50%/bin/megalodon"
    for job in sc.JOBS:
        service = sc.units(job, [program], True)[f"{sc.PREFIX}{job.name}.service"]
        exec_start = next(line for line in service.splitlines() if line.startswith("ExecStart="))
        assert exec_start.startswith("ExecStart='/opt/tools$local/50%%/bin/megalodon' "), exec_start
        assert _as_systemd_reads(exec_start[len("ExecStart="):]) == [program, *job.command], exec_start


@pytest.mark.skipif(shutil.which("systemd-analyze") is None, reason="systemd-analyze is not installed")
def test_systemd_finds_an_installed_program_whose_path_has_a_dollar_or_percent(tmp_path):
    """Live: `systemd-analyze verify` finds the program a unit names, from a folder with `$` and `%` in its name."""
    program = tmp_path / "tools$local" / "50%" / "megalodon"
    program.parent.mkdir(parents=True)
    program.write_text("#!/bin/sh\nexit 0\n")
    program.chmod(0o755)
    units = tmp_path / "units"
    units.mkdir()
    for job in sc.JOBS:
        for name, text in sc.units(job, [str(program)], True).items():
            (units / name).write_text(text)
    services = sorted(str(path) for path in units.glob("*.service"))
    result = subprocess.run(["systemd-analyze", "verify", "--man=no", *services], capture_output=True, text=True,
                            timeout=120, check=False)
    complaints = [line for line in (result.stdout + result.stderr).splitlines()
                  if str(tmp_path) in line or "specifier" in line or "escape" in line or "bad unit" in line]
    assert result.returncode == 0 and not complaints, result.stdout + result.stderr


# Settings for which systemd gives a service a mount or user namespace of its own: in a user's service manager it
# can only do that in a user namespace where root is not mapped (PrivateUsers=), so root's files are seen as nobody's.
NAMESPACED = ("ProtectSystem=", "ProtectHome=", "PrivateTmp=", "PrivateDevices=", "PrivateUsers=", "PrivateMounts=",
              "PrivateNetwork=", "ReadWritePaths=", "ReadOnlyPaths=", "InaccessiblePaths=", "BindPaths=",
              "BindReadOnlyPaths=", "TemporaryFileSystem=", "ProtectKernelTunables=", "ProtectKernelModules=",
              "ProtectKernelLogs=", "ProtectControlGroups=", "ProtectClock=", "ProtectHostname=", "ProtectProc=")


def _service_settings(text):
    section, settings = None, []
    for line in text.splitlines():
        if line.startswith("["):
            section = line
        elif section == "[Service]" and "=" in line:
            settings.append(line)
    return settings


def test_a_user_unit_sees_who_owns_the_system_files(tmp_path):
    """A user unit sets nothing that puts it in a namespace of its own, where every file root owns is nobody's and
    the checks of who owns a program or a setting report the whole system; a system unit keeps the system tree
    read-only."""
    for job in sc.JOBS:
        name = f"{sc.PREFIX}{job.name}.service"
        user = _service_settings(sc.units(job, ["/usr/bin/megalodon"], False)[name])
        assert not [s for s in user if s.startswith(NAMESPACED)], (job.name, user)
        assert "NoNewPrivileges=yes" in user and "Nice=10" in user
        system = _service_settings(sc.units(job, ["/usr/bin/megalodon"], True)[name])
        assert "ProtectSystem=full" in system, job.name
        assert [s for s in system if s.startswith("ReadWritePaths=")] == [f"ReadWritePaths={f}" for f in job.writable]


def _user_manager():
    if shutil.which("systemd-run") is None:
        return False
    state = subprocess.run(["systemctl", "--user", "is-system-running"], capture_output=True, text=True,
                           timeout=30, check=False)
    return state.stdout.strip() in ("running", "degraded")


@pytest.mark.skipif(not _user_manager(), reason="no user service manager here")
def test_live_a_user_service_with_a_units_settings_sees_root_own_the_system_files():
    """Live: a transient user service with each user unit's own [Service] settings sees /usr/bin/env owned by root,
    as the checks compare it with a baseline taken outside any service."""
    skip = ("ExecStart=", "Type=", "Restart=", "RestartSec=", "SuccessExitStatus=")
    seen = {}
    for job in sc.JOBS:
        settings = [s for s in _service_settings(sc.units(job, ["/usr/bin/megalodon"], False)
                                                 [f"{sc.PREFIX}{job.name}.service"]) if not s.startswith(skip)]
        key = tuple(settings)
        if key in seen:
            continue
        result = subprocess.run(["systemd-run", "--user", "--wait", "--pipe", "--quiet",
                                 *[f"--property={s}" for s in settings], "stat", "-c", "%u", "/usr/bin/env"],
                                capture_output=True, text=True, timeout=120, check=False)
        seen[key] = (result.returncode, result.stdout.strip(), result.stderr.strip()[-300:])
    assert all(owner[:2] == (0, "0") for owner in seen.values()), seen


def test_install_takes_the_persistence_and_tamper_baselines_once_its_units_are_enabled(home, tmp_path):
    """The persistence baseline lists units and the links that enable them, and the tamper baseline the units: taken
    before MEGALODON's own were written and enabled, every check would report each of them as new. The units start
    only after both baselines exist, so that no timer runs a check before its baseline."""
    import sys
    log, folder = tmp_path / "order.log", tmp_path / "units"
    program = tmp_path / "baseline.py"
    program.write_text("import sys\nopen(sys.argv[1], 'a').write('baseline ' + sys.argv[2] + '\\n')\n")

    class Logged(Systemctl):
        def __call__(self, system, *args):
            with open(log, "a") as stream:
                stream.write(f"systemctl {args[0]} units={len(list(folder.glob('*')))}\n")
            return super().__call__(system, *args)

    result = sc.install(system=False, only=["persistence", "tamper", "hardening"], directory=folder,
                        launcher=[sys.executable, str(program), str(log)], runner=Logged(), take_baselines=True)
    assert result["ok"] and result["next"] == [], result
    assert log.read_text().splitlines() == ["baseline hardening", "systemctl daemon-reload units=6",
                                            "systemctl enable units=6", "baseline persistence", "baseline tamper",
                                            "systemctl start units=6"]


def test_an_install_over_earlier_baselines_says_to_accept_its_units(home, tmp_path):
    baselines(home, "persistence.json", "tamper.json")
    launcher = ["/usr/bin/env", "PYTHONPATH=/home/owner/MEGALODON", "/usr/bin/python3", "-m", "megalodon"]
    result = sc.install(system=False, only=["persistence", "tamper"], directory=tmp_path / "units", launcher=launcher,
                        runner=Systemctl())
    program = "/usr/bin/env PYTHONPATH=/home/owner/MEGALODON /usr/bin/python3 -m megalodon"
    assert result["next"] == [f"run `{program} persistence accept` so the persistence check records these units",
                              f"run `{program} tamper accept` so the tamper check records these units"]


def test_install_restarts_the_watches_that_run_all_the_time(home, tmp_path):
    """A watch already running keeps the settings of the unit it was started from: install restarts it, and only
    starts the timers, whose services read their unit when they next run."""
    baselines(home, "listeners.json", "devices.json")
    systemctl = Systemctl()
    result = sc.install(system=False, only=["listeners", "devices", "rootkit"], directory=tmp_path / "units",
                        launcher=["/x/megalodon"], runner=systemctl)
    assert result["ok"]
    assert systemctl.calls[-3:] == [
        (False, ("enable", "megalodon-listeners.service", "megalodon-devices.service", "megalodon-rootkit.timer")),
        (False, ("start", "megalodon-rootkit.timer")),
        (False, ("restart", "megalodon-listeners.service", "megalodon-devices.service"))]


def test_an_install_of_other_jobs_over_earlier_baselines_says_to_accept_its_units(home, tmp_path):
    """The response engine runs the persistence and tamper checks on every pass, whether or not their own jobs are
    installed: a new unit from an install of other jobs is new to an earlier baseline of either."""
    launcher = ["/usr/bin/env", "PYTHONPATH=/home/owner/MEGALODON", "/usr/bin/python3", "-m", "megalodon"]
    program = "/usr/bin/env PYTHONPATH=/home/owner/MEGALODON /usr/bin/python3 -m megalodon"
    result = sc.install(system=False, only=["rootkit"], directory=tmp_path / "units", launcher=launcher,
                        runner=Systemctl())
    assert result["next"] == [], "no earlier baseline to tell"
    baselines(home, "persistence.json", "tamper.json")
    result = sc.install(system=False, only=["rootkit"], directory=tmp_path / "units", launcher=launcher,
                        runner=Systemctl())
    assert result["next"] == [f"run `{program} persistence accept` so the persistence check records these units",
                              f"run `{program} tamper accept` so the tamper check records these units"]


def test_a_refused_install_names_the_program_the_units_run(home, tmp_path):
    launcher = ["/usr/bin/env", "PYTHONPATH=/home/owner/MEGALODON", "/usr/bin/python3", "-m", "megalodon"]
    program = "/usr/bin/env PYTHONPATH=/home/owner/MEGALODON /usr/bin/python3 -m megalodon"
    with pytest.raises(sc.ScheduleError) as setup:
        sc.install(system=False, only=["egress"], directory=tmp_path / "units", launcher=launcher, runner=Systemctl())
    assert f"egress: {program} egress learn --minutes 60" in str(setup.value)
    with pytest.raises(sc.ScheduleError) as missing:
        sc.install(system=False, only=["persistence"], directory=tmp_path / "units", launcher=launcher,
                   runner=Systemctl())
    assert f"(see `{program} schedule plan --only persistence`)" in str(missing.value)


WEBHOOK = ('[alerts]\nenabled = true\n[[alerts.destination]]\nname = "phone"\nkind = "webhook"\nformat = "ntfy"\n'
           'url_file = "~/.config/megalodon/alerts/phone.url"\n')


def _settings(home, text):
    (home / ".config/megalodon/settings.toml").write_text(text)


def test_install_refuses_jobs_that_send_alerts_where_none_can_be_read(home, tmp_path, monkeypatch):
    """A watch given --alert reads the settings as it starts, and stops if it cannot: installed, systemd would restart
    it every ten seconds. Refused before a unit is written or a baseline is taken."""
    (home / ".config/megalodon/settings.toml").unlink()
    taken = []
    monkeypatch.setattr(sc.subprocess, "run", lambda *a, **k: taken.append(a) or subprocess.CompletedProcess(a, 0))
    folder, systemctl = tmp_path / "units", Systemctl()
    with pytest.raises(sc.ScheduleError) as refused:
        sc.install(system=True, only=["ancestry", "listeners", "respond"], directory=folder, launcher=["m"],
                   runner=systemctl, take_baselines=True)
    message = str(refused.value)
    assert message.startswith(f"no alert settings at {home}/.config/megalodon/settings.toml, and these jobs send "
                              "alerts: listeners, ancestry. First write the alert settings"), message
    assert f"install -D -m 600 /dev/null {home}/.config/megalodon/settings.toml" in message
    assert (systemctl.calls, taken, folder.exists()) == ([], [], False)


@pytest.mark.parametrize("text, why", [
    ("[alerts\n", "is not valid TOML"),
    ("[alerts]\nenabled = true\n", "needs at least one [[alerts.destination]]"),
    (WEBHOOK, "phone.url"),                                              # the destination's URL file is not there
    ('[alerts]\nenabled = true\n[[alerts.destination]]\nname = "phone"\n', "alerts.destination needs kind"),
    ('[alerts]\nenabled = true\n[[alerts.destination]]\nkind = "syslog"\n', "alerts.destination needs name"),
    ('[alerts]\nenabled = true\n[[alerts.destination]]\nname = "siem"\nkind = "syslog"\nhost = "localhost"\n'
     'facility = ["local0"]\n', "alerts.destination.facility has the wrong type"),
])
def test_install_refuses_alert_settings_a_job_could_not_start_with(home, tmp_path, text, why):
    _settings(home, text)
    baselines(home, "persistence.json")
    with pytest.raises(sc.ScheduleError, match="cannot be used: .*" + __import__("re").escape(why)):
        sc.install(system=False, only=["persistence"], directory=tmp_path / "units", launcher=["m"],
                   runner=Systemctl())
    assert not (tmp_path / "units").exists()


@pytest.mark.parametrize("text", ["", "[alerts]\nenabled = false\n", WEBHOOK])
def test_alert_settings_a_job_can_start_with_are_installed(home, tmp_path, text):
    _settings(home, text)
    secret = home / ".config/megalodon/alerts/phone.url"
    secret.parent.mkdir()
    secret.write_text("https://alerts.example/topic\n")
    secret.chmod(0o600)
    baselines(home, "persistence.json")
    assert sc.alerts_missing([j for j in sc.JOBS if j.name == "persistence"]) is None
    assert sc.install(system=False, only=["persistence"], directory=tmp_path / "units", launcher=["m"],
                      runner=Systemctl())["ok"]


def test_jobs_that_send_no_alerts_need_no_alert_settings(home, tmp_path):
    (home / ".config/megalodon/settings.toml").unlink()
    baselines(home, "response-policy.toml")
    assert sc.alerts_missing([j for j in sc.JOBS if j.name in ("respond", "ransomware")]) is None
    assert sc.install(system=False, only=["respond"], directory=tmp_path / "units", launcher=["m"],
                      runner=Systemctl())["ok"]


def test_the_plan_says_what_the_alert_settings_lack_before_the_install(home, tmp_path):
    (home / ".config/megalodon/settings.toml").unlink()
    baselines(home, "persistence.json")
    result = sc.plan(system=False, only=["persistence"], directory=tmp_path / "u", launcher=["/usr/bin/megalodon"])
    assert result["alerts"] == f"no alert settings at {home}/.config/megalodon/settings.toml"
    assert result["note"] == (
        f"Nothing was written. First no alert settings at {home}/.config/megalodon/settings.toml; write the alert "
        f"settings (docs/off-machine-alerts.md), or an empty file for none: install -D -m 600 /dev/null "
        f"{home}/.config/megalodon/settings.toml. Then run `/usr/bin/megalodon schedule install --yes --only persistence`.")
    both = sc.plan(system=False, only=["persistence", "listeners"], directory=tmp_path / "u", launcher=["m"])
    assert both["note"].startswith("Nothing was written. First take the missing baselines on a system you trust; "
                                   "then no alert settings at "), both["note"]
    _settings(home, '[alerts]\nenabled = true\n[[alerts.destination]]\nname = "phone"\n')
    incomplete = sc.plan(system=False, only=["persistence"], directory=tmp_path / "u", launcher=["m"])
    assert incomplete["alerts"].endswith("cannot be used: alerts.destination needs kind"), incomplete["alerts"]
    _settings(home, "")
    ready = sc.plan(system=False, only=["persistence"], directory=tmp_path / "u", launcher=["m"])
    assert ready["alerts"] is None
    assert ready["note"] == "Nothing was written. Run `m schedule install --yes --only persistence` to install these."


def test_the_cli_refuses_an_install_without_alert_settings(home, tmp_path):
    """Live: `schedule install --yes`, as typed, with a home that has no alert settings."""
    (home / ".config/megalodon/settings.toml").unlink()
    baselines(home, "persistence.json")
    result = subprocess.run([sc.sys.executable, "-m", "megalodon", "schedule", "install", "--yes", "--only",
                             "persistence", "--unit-dir", str(tmp_path / "units")],
                            cwd=Path(sc.__file__).resolve().parents[1], env={"PATH": "/usr/bin:/bin", "HOME": str(home)},
                            capture_output=True, text=True, timeout=60)
    assert result.returncode == 2 and "no alert settings at" in result.stderr, result.stderr
    assert not (tmp_path / "units").exists()


def test_root_s_commands_to_type_say_sudo_where_schedule_was_run_with_it(home, tmp_path, monkeypatch):
    """Typed without sudo, `accept` would run as the operator and record the operator's own settings, not root's."""
    monkeypatch.setattr(sc, "ebpf_missing", lambda: None)
    monkeypatch.setattr(sc.os, "geteuid", lambda: 0)
    monkeypatch.setenv("SUDO_USER", "owner")
    baselines(home, "ebpf.json", "containers.json", "persistence.json")
    result = sc.install(system=True, only=["ancestry", "persistence"], directory=tmp_path / "units", launcher=["m"],
                        runner=Systemctl())
    assert any("`sudo m ebpf accept`" in line for line in result["next"]), result["next"]
    assert any("`sudo m persistence accept`" in line for line in result["next"]), result["next"]
    with pytest.raises(sc.ScheduleError) as missing:
        sc.install(system=True, only=["boot"], directory=tmp_path / "units", launcher=["m"], runner=Systemctl())
    assert "(see `sudo m schedule plan --only boot`)" in str(missing.value)
    plan = sc.plan(system=True, only=["boot"], directory=tmp_path / "units", launcher=["m"])
    assert "`sudo m schedule install --yes --only boot`" in plan["note"]
    result = sc.install(system=False, only=["persistence"], directory=tmp_path / "u", launcher=["m"],
                        runner=Systemctl())
    assert all("sudo" not in line for line in result["next"]), "a user's own units are typed as the user"
    monkeypatch.delenv("SUDO_USER")
    plan = sc.plan(system=True, only=["boot"], directory=tmp_path / "units", launcher=["m"])
    assert "`m schedule install --yes --only boot`" in plan["note"], "a root shell types it as it is"


def test_root_watches_over_an_ebpf_baseline_say_to_accept_their_tracers(home, tmp_path, monkeypatch):
    """The watches load MEGALODON's own eBPF tracers as they start, after the eBPF check's baseline: install says to
    accept them once, as it does for units. Timers load none, nor user units, nor any watch where eBPF cannot run."""
    monkeypatch.setattr(sc, "ebpf_missing", lambda: None)
    program = "m"
    result = sc.install(system=True, only=["ancestry", "rootkit"], directory=tmp_path / "units", launcher=["m"],
                        runner=Systemctl())
    assert result["next"] == [], "no eBPF baseline to tell"
    baselines(home, "ebpf.json", "containers.json")
    result = sc.install(system=True, only=["ancestry", "container-escapes", "containers"], directory=tmp_path / "units",
                        launcher=["m"], runner=Systemctl())
    assert result["next"] == [f"once ancestry, container-escapes have started, run `{program} ebpf accept` so the ebpf "
                              "check records MEGALODON's own tracers"]
    baselines(home, "tamper.json")
    result = sc.install(system=True, only=["ancestry"], directory=tmp_path / "units", launcher=["m"],
                        runner=Systemctl())
    assert result["next"][-1] == (f"once ancestry has started, run `{program} ebpf accept` so the ebpf check records "
                                  f"MEGALODON's own tracers, then `{program} tamper accept`, since the tamper check "
                                  "keeps the ebpf baseline"), "else the next tamper check reports the eBPF accept"
    (home / ".config/megalodon/tamper.json").unlink()
    result = sc.install(system=True, only=["containers", "ebpf"], directory=tmp_path / "units", launcher=["m"],
                        runner=Systemctl())
    assert result["next"] == [], "timers load no tracer"
    result = sc.install(system=False, only=["credentials"], directory=tmp_path / "u", launcher=["m"],
                        runner=Systemctl())
    assert not [line for line in result["next"] if "ebpf" in line], "user units load no eBPF"
    monkeypatch.setattr(sc, "ebpf_missing", lambda: "the kernel has no type information")
    result = sc.install(system=True, only=["ancestry", "ebpf"], directory=tmp_path / "units", launcher=["m"],
                        runner=Systemctl())
    assert result["next"] == [], "where eBPF cannot run, no watch loads a tracer"
