"""Rootkit cross-checks: one view hides something, the other still sees it."""
from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import time

import pytest

from megalodon import response_engine as re_
from megalodon import rootkit_check as rk

linux = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="reads /proc")


@linux
def test_a_process_hidden_from_the_proc_listing_is_found():
    child = subprocess.Popen(["sleep", "30"])
    try:
        time.sleep(0.1)
        # The listing is what a rootkit hooks; the probe and direct lookup still reach the process.
        hiding = lambda proc: rk._listed_pids(proc) - {child.pid}
        found = rk.hidden_processes(max_pid=max(child.pid + 10, 32768), listed=hiding)
        assert [(f["rule_id"], f["pid"]) for f in found] == [("HIDDEN_PROCESS", child.pid)]
        assert found[0]["severity"] == "CRITICAL" and "opens directly in /proc" in found[0]["detail"]
        # Threads are not listed in /proc by design and are never reported.
        assert rk.hidden_processes(max_pid=max(child.pid + 10, 32768)) == []
    finally:
        child.kill()
        child.wait()


def test_a_process_proc_s_hidepid_hides_from_this_account_is_a_gap_not_a_finding(tmp_path):
    # Process 7 answers a signal probe and has no /proc entry, as every other account's process does for an
    # account without CAP_SYS_PTRACE when /proc is mounted hidepid=invisible. Process 9 opens directly but is not
    # listed: hidepid cannot do that, so it is still reported.
    (tmp_path / "9").mkdir()
    probe = dict(proc=str(tmp_path), max_pid=16, listed=lambda proc: set(), exists=lambda pid: pid in (7, 9))
    gaps = []
    found = rk.hidden_processes(**probe, gaps=gaps, hidepid=lambda proc: "hidepid=invisible")
    assert [(f["rule_id"], f["pid"]) for f in found] == [("HIDDEN_PROCESS", 9)]
    assert gaps == ["1 process answers a signal probe, but /proc (hidepid=invisible) hides it from this account, "
                    "so it was not compared: run as root"]
    # Where nothing hides processes from this account, a process missing from both views is reported.
    gaps = []
    found = rk.hidden_processes(**probe, gaps=gaps, hidepid=lambda proc: None)
    assert [(f["rule_id"], f["pid"]) for f in found] == [("HIDDEN_PROCESS", 7), ("HIDDEN_PROCESS", 9)]
    assert gaps == []


MOUNTED_PROC = "22 1 0:5 / {point} rw,nosuid,nodev,noexec,relatime shared:13 - proc proc rw{options}\n"


@pytest.mark.parametrize("mounts, capabilities, hides", [
    ([",hidepid=invisible"], "0000000000000000", "hidepid=invisible"),
    ([",hidepid=2"], "0000000000000000", "hidepid=invisible"),           # kernels before 5.8 print numbers
    ([",hidepid=ptraceable"], "0000000000000000", "hidepid=ptraceable"),
    ([",hidepid=4"], "0000000000000000", "hidepid=ptraceable"),
    ([",hidepid=noaccess"], "0000000000000000", None),                    # listed, only their files are closed
    ([",hidepid=1"], "0000000000000000", None),
    ([",hidepid=off"], "0000000000000000", None),
    ([""], "0000000000000000", None),
    ([",hidepid=invisible"], "000001ffffffffff", None),                   # CAP_SYS_PTRACE sees every process
    ([",hidepid=invisible"], "0000000000080000", None),
    ([",hidepid=invisible,gid={gid}"], "0000000000000000", None),         # the gid= group sees every process
    ([",hidepid=ptraceable,gid={gid}"], "0000000000000000", "hidepid=ptraceable"),
    ([",hidepid=invisible,gid=4242"], "0000000000000000", "hidepid=invisible"),
    (["", ",hidepid=invisible"], "0000000000000000", "hidepid=invisible"),  # the last mount is the one seen
    ([",hidepid=invisible", ""], "0000000000000000", None),
    ([",hidepid=invisible", "tmpfs"], "0000000000000000", None),          # something else mounted on top
])
def test_which_hidepid_hides_other_processes_from_this_account(tmp_path, monkeypatch, mounts, capabilities, hides):
    # An account outside group 0, which the kernel exempts when the mount gives no gid=.
    monkeypatch.setattr(rk.os, "getegid", lambda: 1000)
    monkeypatch.setattr(rk.os, "getgroups", lambda: [1000, 27])
    proc = tmp_path / "my proc"                                              # mountinfo escapes the space
    (proc / "self").mkdir(parents=True)
    point = str(proc).replace(" ", "\\040")
    lines = "21 1 8:1 / / rw - ext4 /dev/sda1 rw\n"
    for options in mounts:
        if options == "tmpfs":
            lines += f"23 22 0:6 / {point} rw - tmpfs tmpfs rw\n"
        else:
            lines += MOUNTED_PROC.format(point=point, options=options.format(gid=os.getegid()))
    (proc / "self/mountinfo").write_text(lines)
    (proc / "self/status").write_text(f"Name:\tpython3\nCapInh:\t0000000000000000\nCapEff:\t{capabilities}\n")
    assert rk._hidepid(str(proc)) == hides


# Characters the kernel leaves as they are in a mount's source (it escapes only space, tab, line feed and backslash),
# though Python's splitlines() ends a line at them and its split() ends a field at some.
ODD_SOURCES = ["proc\rx", "proc\x0bx", "proc\x0cx", "proc\x1cx", "proc\x1dx", "proc\x1ex", "proc\x85x",
               "proc\u2028x", "proc\u2029x", "proc\xa0x"]


@pytest.mark.parametrize("source", ODD_SOURCES)
def test_hidepid_is_read_from_a_proc_mount_line_as_the_kernel_writes_it(tmp_path, monkeypatch, source):
    monkeypatch.setattr(rk.os, "getegid", lambda: 1000)
    monkeypatch.setattr(rk.os, "getgroups", lambda: [1000])
    (tmp_path / "self").mkdir()
    (tmp_path / "self/status").write_text("Name:\tpython3\nCapEff:\t0000000000000000\n")
    line = MOUNTED_PROC.format(point=tmp_path, options=",hidepid=invisible")
    line = line.replace(" - proc proc ", f" - proc {source} ")
    (tmp_path / "self/mountinfo").write_bytes(line.encode())
    assert rk._hidepid(str(tmp_path)) == "hidepid=invisible"
    # A mount line before it with the same characters does not change which line is read last.
    other = f"23 1 0:6 / /srv/a{source}b rw - tmpfs {source} rw\n"
    (tmp_path / "self/mountinfo").write_bytes((other + line).encode())
    assert rk._hidepid(str(tmp_path)) == "hidepid=invisible"
    (tmp_path / "self/mountinfo").write_bytes((line + MOUNTED_PROC.format(point=tmp_path, options="")).encode())
    assert rk._hidepid(str(tmp_path)) is None, "the last mount on /proc is the one seen"


@pytest.mark.parametrize("source", ODD_SOURCES)
def test_filesystems_reads_mountinfo_lines_and_paths_as_the_kernel_writes_them(tmp_path, source):
    (tmp_path / "proc/self").mkdir(parents=True)
    table = ("21 1 8:1 / / rw - btrfs /dev/sda1 rw\n"
             f"22 21 0:6 /{source} /usr/lib rw shared:2 - ext4 /dev/{source} rw\n"
             f"23 21 0:7 / /srv/a\\011b\\134c\\012d\\040e rw - xfs {source} rw\n"
             f"24 21 0:8 / /srv/{source} rw - tmpfs tmpfs rw\n")
    (tmp_path / "proc/self/mountinfo").write_bytes(table.encode())
    assert rk._filesystems(str(tmp_path)) == {
        "/": "btrfs", "/usr/lib": "ext4", "/srv/a\tb\\c\nd e": "xfs", f"/srv/{source}": "tmpfs"}


@pytest.mark.parametrize("egid, groups, hides", [
    (0, [0], None),                                   # root without CAP_SYS_PTRACE still has group 0
    (1000, [1000, 0], None),                          # a member of group 0
    (1000, [1000], "hidepid=invisible"),
])
def test_hidepid_invisible_with_no_gid_exempts_group_0_as_the_kernel_does(tmp_path, monkeypatch, egid, groups, hides):
    # The kernel's exemption group defaults to 0 and mountinfo leaves gid=0 out: `hidepid=invisible` alone.
    monkeypatch.setattr(rk.os, "getegid", lambda: egid)
    monkeypatch.setattr(rk.os, "getgroups", lambda: groups)
    (tmp_path / "self").mkdir()
    (tmp_path / "self/mountinfo").write_text(MOUNTED_PROC.format(point=tmp_path, options=",hidepid=invisible"))
    (tmp_path / "self/status").write_text("Name:\tpython3\nCapEff:\t0000000000000000\n")
    assert rk._hidepid(str(tmp_path)) == hides
    (tmp_path / "self/mountinfo").write_text(MOUNTED_PROC.format(point=tmp_path, options=",hidepid=ptraceable"))
    assert rk._hidepid(str(tmp_path)) == "hidepid=ptraceable", "ptraceable exempts no group"


@linux
def test_a_port_missing_from_the_socket_tables_is_found():
    with socket.socket() as backdoor, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as quiet:
        backdoor.bind(("127.0.0.1", 0))   # conflicts with the probe's wildcard bind; never reachable
        backdoor.listen(1)
        port = backdoor.getsockname()[1]
        quiet.bind(("127.0.0.1", 0))
        udp = quiet.getsockname()[1]

        def hiding(root):
            ports, gaps = rk.table_ports(root)
            return {"tcp": ports["tcp"] - {port}, "udp": ports["udp"] - {udp}}, gaps
        found, _ = rk.hidden_ports(tables=hiding, first_port=1024)
        assert {(f["protocol"], f["port"]) for f in found} == {("tcp", port), ("udp", udp)}
        clean, _ = rk.hidden_ports(first_port=1024)
        assert not [f for f in clean if f["port"] in (port, udp)], "a listed socket is not hidden"


def test_kernel_module_lists_that_disagree(tmp_path):
    for name, live in (("ext4", True), ("hidden_lkm", True), ("builtin_thing", False)):
        (tmp_path / "sys/module" / name).mkdir(parents=True)
        if live:
            (tmp_path / "sys/module" / name / "initstate").write_text("live\n")
    (tmp_path / "proc").mkdir()
    (tmp_path / "proc/modules").write_text("ext4 1000 1 - Live 0x0\nunlinked_kobj 10 0 - Live 0x0\n")
    found, gaps = rk.module_findings(str(tmp_path))
    assert gaps == [] and [f["subject"] for f in found] == ["hidden_lkm", "unlinked_kobj"]
    (tmp_path / "proc/modules").unlink()
    assert rk.module_findings(str(tmp_path))[1] == [
        "the kernel has no loadable modules (/proc/modules is absent); nothing to compare"]


def test_forced_module_taint_is_reported_and_others_noted(tmp_path):
    (tmp_path / "proc/sys/kernel").mkdir(parents=True)
    (tmp_path / "proc/sys/kernel/tainted").write_text(str((1 << 1) | (1 << 12)))
    kernel, found = rk.taint(str(tmp_path))
    assert kernel["flags"] == ["F (a module was loaded by force)", "O (out-of-tree module)"]
    assert [f["rule_id"] for f in found] == ["KERNEL_FORCED_MODULE"]


def test_a_folder_hidden_from_its_listing_is_found(tmp_path, monkeypatch):
    for name in ("a", "b", ".x-rootkit"):
        (tmp_path / "etc" / name).mkdir(parents=True)
    monkeypatch.setattr(rk, "_filesystems", lambda root: {"/": "ext4"})
    assert rk.hidden_directories(str(tmp_path), directories=("/etc",)) == ([], [])
    real = os.scandir

    class Hiding:
        def __init__(self, path):
            self.inner = real(path)

        def __enter__(self):
            return (e for e in self.inner if e.name != ".x-rootkit")

        def __exit__(self, *exc):
            self.inner.close()
    monkeypatch.setattr(rk.os, "scandir", Hiding)
    found, _ = rk.hidden_directories(str(tmp_path), directories=("/etc",))
    assert [(f["rule_id"], f["expected"], f["listed"]) for f in found] == [("HIDDEN_DIRECTORY", 3, 2)]
    monkeypatch.setattr(rk, "_filesystems", lambda root: {"/": "btrfs"})
    assert rk.hidden_directories(str(tmp_path), directories=("/etc",))[0] == [], "btrfs does not count"
    assert rk.hidden_directories(str(tmp_path), directories=("/etc",))[1] == [
        "1 folder is on a filesystem that does not count subfolders and was not compared"]
    (tmp_path / "srv").mkdir()
    assert rk.hidden_directories(str(tmp_path), directories=("/etc", "/srv"))[1] == [
        "2 folders are on filesystems that do not count subfolders and were not compared"]


def test_preloaded_and_hidden_libraries(tmp_path, monkeypatch):
    (tmp_path / "etc").mkdir()
    assert rk.preload_findings(str(tmp_path)) == ([], [])
    (tmp_path / "usr/lib").mkdir(parents=True)
    (tmp_path / "usr/lib/libhide.so").write_bytes(b"\x7fELF")
    (tmp_path / "etc/ld.so.preload").write_text("# comment\n/usr/lib/libhide.so\n")
    found, _ = rk.preload_findings(str(tmp_path))
    assert [f["rule_id"] for f in found] == ["PRELOAD_LIBRARY"]
    real = os.scandir

    class Hiding:
        def __init__(self, path):
            self.inner = real(path)

        def __enter__(self):
            return (e for e in self.inner if e.name != "libhide.so")

        def __exit__(self, *exc):
            self.inner.close()
    monkeypatch.setattr(rk.os, "scandir", Hiding)
    found, _ = rk.preload_findings(str(tmp_path))
    assert [f["rule_id"] for f in found] == ["PRELOAD_LIBRARY", "HIDDEN_FILE"]


# Each as glibc 2.39's ld.so read it (a chroot with the real loader; a library that said the name it was loaded as).
@pytest.mark.parametrize("data, names", [
    (b"/lib/a.so\n", [b"/lib/a.so"]),
    (b"/lib/a.so:/lib/b.so\t/lib/c.so", [b"/lib/a.so", b"/lib/b.so", b"/lib/c.so"]),
    (b"#a\n/lib/a.so\n", [b"/lib/a.so"]),
    (b"/lib/none.so # not this\n", [b"/lib/none.so"]),
    (b"# only this\n", []),
    (b"", []),
    # rtld.c looks for the next `#` only in the file's first bytes, so a later comment is read as names.
    (b"# " + b"x" * 30 + b"\n#libmark.so\n", [b"#libmark.so"]),
    (b"# a\n# b\n", [b"b"]),
    (b"# first comment\n# second\n# third\n", [b"second", b"#", b"third"]),
    (b"# a\n# b", [b"#", b"b"]),
    # Only `:`, space, tab and line feed split names; a NUL ends one, and nothing after it is read.
    (b"/lib/markcr.so\r\n", [b"/lib/markcr.so\r"]),
    (b"/lib/a\x0bb.so\n", [b"/lib/a\x0bb.so"]),
    ("/lib/a\u00a0b.so\n".encode(), ["/lib/a\u00a0b.so".encode()]),
    (b"/lib/mark.so\0\n", [b"/lib/mark.so"]),
    (b"/lib/mark.so\0\n/lib/mark2.so\n", [b"/lib/mark.so"]),
])
def test_preloaded_libraries_are_the_names_glibc_reads(tmp_path, data, names):
    assert [name for name, _ in rk.preload_names(data)] == names
    (tmp_path / "etc").mkdir()
    (tmp_path / "etc/ld.so.preload").write_bytes(data)
    found, gaps = rk.preload_findings(str(tmp_path))
    assert [f["rule_id"] for f in found] == (["PRELOAD_LIBRARY"] if names else []) and gaps == []


@linux
def test_a_hidden_library_whose_name_has_a_character_glibc_does_not_split_at_is_found(tmp_path, monkeypatch):
    (tmp_path / "etc").mkdir()
    (tmp_path / "usr/lib").mkdir(parents=True)
    name = b"lib\x0bhide\xff.so"
    library = os.path.join(os.fsencode(tmp_path), b"usr/lib", name)
    with open(library, "wb") as f:
        f.write(b"\x7fELF")
    (tmp_path / "etc/ld.so.preload").write_bytes(b"/usr/lib/" + name + b"\n")
    real = os.scandir

    class Hiding:
        def __init__(self, path):
            self.inner = real(path)

        def __enter__(self):
            return (e for e in self.inner if os.fsencode(e.name) != name)

        def __exit__(self, *exc):
            self.inner.close()
    monkeypatch.setattr(rk.os, "scandir", Hiding)
    found, _ = rk.preload_findings(str(tmp_path))
    assert [f["rule_id"] for f in found] == ["PRELOAD_LIBRARY", "HIDDEN_FILE"]
    assert found[0]["libraries"] == ["/usr/lib/lib\\x0bhide\\xff.so"], "shown so its odd characters can be seen"


def test_a_nul_in_the_preload_file_does_not_stop_the_check(tmp_path):
    (tmp_path / "etc").mkdir()
    (tmp_path / "proc").mkdir()
    (tmp_path / "etc/ld.so.preload").write_bytes(b"/usr/lib/libhide.so\0\n")
    report = rk.check(str(tmp_path), ports=False, max_pid=1)
    assert [f["rule_id"] for f in report["findings"]] == ["PRELOAD_LIBRARY"]



@pytest.mark.parametrize("data", [b"a\n" * 400_000, b"#x\n" * 300_000, b"#" + b"x" * 1_000_000],
                         ids=["names", "comments", "one-comment"])
def test_a_large_preload_file_is_read_in_one_pass(data):
    # Line numbers are carried forward and comments blanked a line at a time, not recounted from the start for
    # each name: 400,000 names took about 60 s when each name's line was counted from the file's start.
    started = time.monotonic()
    names = rk.preload_names(data)
    assert time.monotonic() - started < 5
    if data.startswith(b"a"):
        assert (len(names), names[-1]) == (400_000, (b"a", 400_000))

@linux
def test_this_machine_is_clean_and_findings_reach_the_response_engine(tmp_path):
    report = rk.check(max_pid=65536)
    assert report["findings"] == [] and report["schema"] == rk.SCHEMA
    report["findings"] = [rk._finding("HIDDEN_PROCESS", "4242", "process 4242 ...", pid=4242, program="/tmp/.x"),
                          rk._finding("HIDDEN_PORT", "tcp:31337", "...", protocol="tcp", port=31337)]
    signals = re_.rootkit_signals(report)
    policy = tmp_path / "policy.toml"
    re_.write_default_policy(policy)
    re_.run(policy_path=policy, ledger=tmp_path / "ledger.jsonl", state_path=tmp_path / "state.json",
            signals=signals, protected=set())
    decisions = [json.loads(line) for line in (tmp_path / "ledger.jsonl").read_text().splitlines()]
    assert {d["playbook"] for d in decisions} == {"rootkit"}
    assert all({a["action"] for a in d["actions"]} == {"collect_evidence", "notify"} for d in decisions)


def test_cli(capsys, monkeypatch):
    from megalodon.cli import main
    monkeypatch.setattr(rk, "check", lambda **kw: dict(schema=rk.SCHEMA, findings=[], gaps=[], kw=sorted(kw)))
    with pytest.raises(SystemExit) as exit_:
        main(["rootkit", "check", "--skip-ports", "--max-pid", "1000"])
    assert exit_.value.code == 0
    assert json.loads(capsys.readouterr().out)["kw"] == ["max_pid", "ports"]


def test_a_hidden_port_on_another_address_is_found():
    """A backdoor bound to one address, not loopback's 127.0.0.1, is in use on every probe of that port."""
    with socket.socket() as backdoor, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as quiet:
        backdoor.bind(("127.0.0.2", 0))   # stands in for a machine's network address: not 127.0.0.1
        backdoor.listen(1)
        port = backdoor.getsockname()[1]
        quiet.bind(("127.0.0.2", 0))
        udp = quiet.getsockname()[1]

        def hiding(root):
            ports, gaps = rk.table_ports(root)
            return {"tcp": ports["tcp"] - {port}, "udp": ports["udp"] - {udp}}, gaps
        found, _ = rk.hidden_ports(tables=hiding, first_port=min(port, udp))
        assert {(f["protocol"], f["port"]) for f in found} >= {("tcp", port), ("udp", udp)}


@pytest.mark.parametrize('family, address', [(socket.AF_INET, '0.0.0.0'), (socket.AF_INET6, '::')])
def test_tcp_probe_uses_requested_address_family(monkeypatch, family, address):
    from unittest.mock import MagicMock

    factory = MagicMock()
    probe = factory.return_value.__enter__.return_value
    monkeypatch.setattr(rk.socket, 'socket', factory)

    assert rk._in_use('tcp', family, 43210) is False

    factory.assert_called_once_with(family, socket.SOCK_STREAM)
    probe.bind.assert_called_once_with((address, 43210))
    if family == socket.AF_INET6:
        probe.setsockopt.assert_called_once_with(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    else:
        probe.setsockopt.assert_not_called()


@pytest.mark.skipif(not socket.has_ipv6, reason="needs IPv6")
def test_a_hidden_ipv6_port_is_found():
    with _ipv6_listener_on_a_port_free_for_ipv4() as listener:
        listener.listen(1)
        port = listener.getsockname()[1]
        assert rk._in_use("tcp", socket.AF_INET6, port) is True
        assert rk._in_use("tcp", socket.AF_INET, port) is False, "an IPv6 socket is not reported for IPv4"


def _ipv6_listener_on_a_port_free_for_ipv4(tries=20):
    """An IPv6 socket bound on ::1 whose port number no IPv4 socket on this machine holds.

    The kernel picks the IPv6 port without looking at IPv4, so an unrelated IPv4 socket on the runner can
    already hold the same number. The IPv4 check above would then see that socket, not a bug, so such a
    port is given back and another one tried."""
    for _ in range(tries):
        try:
            listener = socket.socket(socket.AF_INET6)
        except OSError:
            pytest.skip("no IPv6 socket here")
        try:
            listener.bind(("::1", 0))
        except OSError:
            listener.close()
            pytest.skip("no IPv6 loopback here")
        port = listener.getsockname()[1]
        # The same bind the module's IPv4 probe makes, closed at once.
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as ipv4:
            try:
                ipv4.bind(("0.0.0.0", port))
            except OSError:
                listener.close()
                continue
        return listener
    pytest.skip(f"no port free for both IPv6 and IPv4 in {tries} tries")


# The kernel escapes only a line feed and a backslash in the Name: line of /proc/PID/status, the name a process
# gives itself; each of these it writes raw.
@linux
@pytest.mark.parametrize("mark", [b"\r", b"\x0b", b"\x0c", b"\x1c", b"\x1d", b"\x1e", b"\xc2\x85", b"\xe2\x80\xa8"],
                         ids=["cr", "vt", "ff", "x1c", "x1d", "x1e", "u0085", "u2028"])
def test_a_hidden_process_cannot_name_itself_a_thread_of_another(mark):
    name = b"x" + mark + b"Tgid:\t1"
    code = f"import ctypes, time; ctypes.CDLL(None).prctl(15, {name!r}, 0, 0, 0); time.sleep(30)"
    child = subprocess.Popen([sys.executable, "-c", code])
    try:
        deadline = time.monotonic() + 10
        while open(f"/proc/{child.pid}/comm", "rb").read() != name + b"\n" and time.monotonic() < deadline:
            time.sleep(0.05)
        assert open(f"/proc/{child.pid}/status", "rb").read().startswith(b"Name:\t" + name + b"\n")
        hiding = lambda proc: rk._listed_pids(proc) - {child.pid}
        found = rk.hidden_processes(max_pid=max(child.pid + 10, 32768), listed=hiding)
        assert [(f["rule_id"], f["pid"]) for f in found] == [("HIDDEN_PROCESS", child.pid)]
    finally:
        child.kill()
        child.wait()
