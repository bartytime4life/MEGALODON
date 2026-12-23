"""Listener watch: new listeners, ports taken over by another program, and wider exposure."""
from __future__ import annotations

import ipaddress
import json
import os
import socket
import stat
import shutil
import subprocess
import sys

import pytest

from megalodon import listener_watch as lw

linux = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="reads /proc")
HEADER = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"


def _hex(address):
    packed = ipaddress.ip_address(address).packed
    return "".join(f"{int.from_bytes(packed[i:i + 4], sys.byteorder):08X}" for i in range(0, len(packed), 4))


def fake_proc(root, sockets, processes):
    """sockets: (table, address, port, state, inode); processes: {pid: (exe, comm, [inodes][, argv[, cwd]])}."""
    net = root / "proc/net"
    net.mkdir(parents=True, exist_ok=True)
    rows = {name: [] for name in ("tcp", "tcp6", "udp", "udp6")}
    for table, address, port, state, inode in sockets:
        unspecified = "::" if table.endswith("6") else "0.0.0.0"
        rows[table].append(f"   0: {_hex(address)}:{port:04X} {_hex(unspecified)}:0000 {state} 00000000:00000000 "
                           f"00:00000000 00000000     0        0 {inode} 1 0000000000000000 100 0 0 10 0\n")
    for name, lines in rows.items():
        (net / name).write_text(HEADER + "".join(lines), encoding="ascii")
    (net / "if_inet6").write_text("", encoding="ascii")
    sysctl = root / "proc/sys/net/ipv4"
    sysctl.mkdir(parents=True, exist_ok=True)
    (sysctl / "ip_local_port_range").write_text("32768\t60999\n", encoding="ascii")
    for pid, (exe, comm, inodes, *run) in processes.items():
        proc = root / "proc" / str(pid)
        (proc / "fd").mkdir(parents=True)
        (proc / "comm").write_text(comm + "\n", encoding="utf-8")
        if exe:                                  # None: the executable's link cannot be read
            os.symlink(exe, proc / "exe")
        if run:
            (proc / "cmdline").write_bytes(b"".join(a.encode() + b"\0" for a in run[0]))
        if len(run) > 1:
            os.symlink(run[1], proc / "cwd")
        for fd, inode in enumerate(inodes, start=3):
            os.symlink(f"socket:[{inode}]", proc / "fd" / str(fd))
    return str(root)


BASE_SOCKETS = [("tcp", "0.0.0.0", 22, "0A", 101), ("tcp6", "::", 22, "0A", 102),
                ("tcp", "127.0.0.1", 5432, "0A", 103), ("udp", "0.0.0.0", 5353, "07", 104),
                ("udp", "0.0.0.0", 45000, "07", 105), ("tcp", "192.168.1.5", 50000, "01", 106)]
BASE_PROCESSES = {100: ("/usr/sbin/sshd", "sshd", [101, 102]), 200: ("/usr/lib/postgresql/bin/postgres", "postgres", [103]),
                  300: ("/usr/sbin/avahi-daemon", "avahi-daemon", [104, 105]), 400: ("/usr/bin/curl", "curl", [106])}


def state(tmp_path, name, extra_sockets=(), extra_processes=None, replace=None):
    sockets = [s for s in BASE_SOCKETS if not replace or s[4] not in replace] + list(extra_sockets)
    processes = {**BASE_PROCESSES, **(extra_processes or {})}
    return lw.snapshot(root=fake_proc(tmp_path / name, sockets, processes))


def by_key(findings):
    return {(f["rule_id"], f["listener"]): f for f in findings}


# ------------------------------------------------------------- snapshot

def test_snapshot_groups_families_and_skips_clients(tmp_path):
    snap = state(tmp_path, "a")
    assert sorted(snap["listeners"]) == ["tcp:22", "tcp:5432", "udp:5353"], "no clients or outgoing UDP"
    ssh = snap["listeners"]["tcp:22"]
    assert ssh["scope"] == "all" and ssh["addresses"] == ["0.0.0.0:22", "[::]:22"]
    assert ssh["programs"] == [{"path": "/usr/sbin/sshd", "name": "sshd"}] and ssh["owners_known"]
    assert snap["listeners"]["tcp:5432"]["scope"] == "loopback"
    assert snap["gaps"] == []
    orphan = lw.snapshot(root=fake_proc(tmp_path / "b", [("tcp", "0.0.0.0", 8080, "0A", 900)], {}))
    assert orphan["listeners"]["tcp:8080"]["owners_known"] is False
    assert orphan["gaps"] == ["no visible program owns tcp:8080"]


# ------------------------------------------------------------- compare

@pytest.mark.parametrize("exe,comm,address,severity,technique", [
    ("/usr/bin/nginx", "nginx", "0.0.0.0", "MEDIUM", None),
    ("/usr/bin/nginx", "nginx", "127.0.0.1", "LOW", None),
    ("/usr/bin/python3.12", "python3", "0.0.0.0", "MEDIUM", None),
    ("/bin/sh", "sh", "0.0.0.0", "HIGH", "T1059"),
    ("/usr/bin/ncat", "ncat", "127.0.0.1", "HIGH", "T1059"),
    ("/tmp/.x/agent", "agent", "0.0.0.0", "HIGH", None),
    ("/dev/shm/agent (deleted)", "agent", "0.0.0.0", "HIGH", None),
])
def test_new_listener_severity_follows_owner_and_reach(tmp_path, exe, comm, address, severity, technique):
    old = state(tmp_path, "old")
    new = state(tmp_path, "new", [("tcp", address, 4444, "0A", 500)], {500: (exe, comm, [500])})
    findings, closed = lw.compare(old, new)
    assert [f["rule_id"] for f in findings] == ["NEW_LISTENER"] and closed == []
    found = findings[0]
    assert (found["listener"], found["severity"]) == ("tcp:4444", severity)
    assert ("T1059" in found["techniques"]) == (technique == "T1059")
    if comm == "python3":
        assert found["detail"]["reasons"] == ["/usr/bin/python3.12 is a script interpreter"]
    if "deleted" in exe:
        assert found["programs"][0]["flags"] == ["deleted", "temporary"]



@pytest.mark.parametrize("argv,cwd", [(["python3", "/tmp/.x/bind.py"], "/"),
                                      (["python3", "-u", "bind.py"], "/dev/shm/.x"),
                                      (["sh", "/var/tmp/.s/listen.sh"], "/"),
                                      (["python3", "-Wonce", "/tmp/.x/bind.py"], "/"),
                                      (["python3", "-W", "ignore", "/tmp/.x/bind.py"], "/"),
                                      (["sh", "-o", "errexit", "/var/tmp/.s/listen.sh"], "/")])
def test_an_installed_interpreter_running_a_temporary_script_is_a_strong_sign(tmp_path, argv, cwd):
    """`python3 /tmp/.x/bind.py`: the interpreter is installed, the script was dropped. It was only noted as a script
    interpreter, MEDIUM, as egress watch would not have it."""
    old = state(tmp_path, "old")
    exe = "/usr/bin/python3.12" if argv[0] == "python3" else "/usr/bin/dash"
    new = state(tmp_path, "new", [("tcp", "0.0.0.0", 4444, "0A", 500)], {500: (exe, argv[0], [500], argv, cwd)})
    found = lw.compare(old, new)[0][0]
    assert (found["rule_id"], found["severity"]) == ("NEW_LISTENER", "HIGH")
    script = os.path.join(cwd, argv[-1])
    assert found["programs"][0]["flags"] == ["temporary_script"] and found["programs"][0]["script"] == script
    assert f"{exe} runs {script}, a script in a temporary folder" in found["detail"]["reasons"]


def test_an_installed_interpreter_running_an_installed_script_is_only_noted(tmp_path):
    old = state(tmp_path, "old")
    for name, argv, cwd in (("a", ["python3", "/opt/app/serve.py"], "/"), ("b", ["python3", "serve.py"], "/srv/app"),
                            ("c", ["python3", "-m", "http.server"], "/tmp")):
        new = state(tmp_path, name, [("tcp", "0.0.0.0", 4444, "0A", 500)],
                    {500: ("/usr/bin/python3.12", "python3", [500], argv, cwd)})
        found = lw.compare(old, new)[0][0]
        assert found["severity"] == "MEDIUM" and "flags" not in found["programs"][0], name
        assert found["detail"]["reasons"] == ["/usr/bin/python3.12 is a script interpreter"]


@pytest.mark.parametrize("exe,argv", [("/usr/bin/python3.12", ["python3", "-c", "import socket; s = socket.socket()"]),
                                      ("/usr/bin/python3.12", ["python3", "-Ic", "import socket"]),
                                      ("/usr/bin/dash", ["sh", "-c", "nc -l 4444"]),
                                      ("/usr/bin/bash", ["bash", "-lc", "exec serve"]),
                                      ("/usr/bin/perl", ["perl", "-e", "use IO::Socket"]),
                                      ("/usr/bin/node", ["node", "--eval", "require('net')"])])
def test_a_program_given_as_text_in_a_temporary_folder_is_not_a_temporary_script(tmp_path, exe, argv):
    """`python3 -c CODE` run with /tmp as its working folder names no file: CODE is not /tmp/CODE. It is judged as
    the same command run anywhere else is."""
    held = [("tcp", "0.0.0.0", 4444, "0A", 500), ("udp", "0.0.0.0", 45100, "07", 501)]
    old = state(tmp_path, "old")
    here, there = (state(tmp_path, cwd.strip("/") or "root", held, {500: (exe, argv[0], [500, 501], argv, cwd)})
                   for cwd in ("/tmp", "/"))
    assert "script" not in here["listeners"]["tcp:4444"]["programs"][0]
    assert "temporary_script" not in here["listeners"]["tcp:4444"]["programs"][0].get("flags", [])
    assert sorted(here["listeners"]) == sorted(there["listeners"])
    assert [(f["rule_id"], f["severity"]) for f in lw.compare(old, here)[0]] == [
        (f["rule_id"], f["severity"]) for f in lw.compare(old, there)[0]]


def test_an_interpreter_whose_executable_cannot_be_read_is_still_listed(tmp_path):
    """With /proc/PID/exe unreadable, the process name says python3; the snapshot went on without a script."""
    new = state(tmp_path, "new", [("tcp", "0.0.0.0", 4444, "0A", 500)],
                {500: (None, "python3", [500], ["python3", "/tmp/.x/bind.py"], "/")})
    program = new["listeners"]["tcp:4444"]["programs"][0]
    assert program["path"] == "[python3]" and program.get("kind") == "interpreter" and "script" not in program


def test_a_temporary_script_holding_an_outgoing_range_udp_port_is_not_a_client(tmp_path):
    """The outgoing-range UDP port of a script in /tmp was skipped as a client, so the listener was never seen."""
    held = [("udp", "0.0.0.0", 45100, "07", 510)]
    plain = state(tmp_path, "plain", held,
                  {510: ("/usr/bin/python3.12", "python3", [510], ["python3", "/opt/a.py"], "/")})
    assert "udp:45100" not in plain["listeners"]
    dropped = state(tmp_path, "dropped", held,
                    {510: ("/usr/bin/python3.12", "python3", [510], ["python3", "/tmp/.u/a.py"], "/")})
    assert dropped["listeners"]["udp:45100"]["programs"][0]["flags"] == ["temporary_script"]


def test_two_processes_of_one_interpreter_on_a_port_keep_the_signs(tmp_path):
    new = state(tmp_path, "new", [("tcp", "0.0.0.0", 4444, "0A", 500)],
                {500: ("/usr/bin/python3.12", "python3", [500], ["python3", "/tmp/.x/bind.py"], "/"),
                 501: ("/usr/bin/python3.12", "python3", [500], ["python3", "/opt/app/worker.py"], "/")})
    assert new["listeners"]["tcp:4444"]["programs"][0]["flags"] == ["temporary_script"]

def test_a_port_taken_over_by_another_program(tmp_path):
    old = state(tmp_path, "old")
    swapped = state(tmp_path, "swap", [("tcp", "0.0.0.0", 22, "0A", 601)], {600: ("/usr/local/bin/sshd2", "sshd2", [601])},
                    replace={101, 102})
    found = by_key(lw.compare(old, swapped)[0])
    changed = found[("LISTENER_PROGRAM_CHANGED", "tcp:22")]
    assert changed["severity"] == "MEDIUM" and changed["detail"]["previous_programs"] == ["/usr/sbin/sshd"]
    dropped = state(tmp_path, "tmp", [("tcp", "0.0.0.0", 22, "0A", 701)], {700: ("/var/tmp/sshd", "sshd", [701])},
                    replace={101, 102})
    assert by_key(lw.compare(old, dropped)[0])[("LISTENER_PROGRAM_CHANGED", "tcp:22")]["severity"] == "HIGH"
    hidden = state(tmp_path, "hidden", [("tcp", "0.0.0.0", 22, "0A", 801)], {}, replace={101, 102})
    assert ("LISTENER_PROGRAM_CHANGED", "tcp:22") not in by_key(lw.compare(old, hidden)[0]), \
        "an owner that is not visible is not a change"


def test_wider_exposure_and_closed_listeners(tmp_path):
    old = state(tmp_path, "old")
    exposed = state(tmp_path, "wide", [("tcp", "0.0.0.0", 5432, "0A", 103)], replace={103})
    found = by_key(lw.compare(old, exposed)[0])[("LISTENER_EXPOSED", "tcp:5432")]
    assert found["severity"] == "MEDIUM" and found["detail"]["previous_scope"] == "loopback"
    assert found["techniques"] == ["T1133"]
    narrowed = state(tmp_path, "narrow", [("tcp", "127.0.0.1", 22, "0A", 101)], replace={101, 102})
    findings, closed = lw.compare(old, narrowed)
    assert findings == [], "less exposure is not a finding"
    gone = state(tmp_path, "gone", replace={104, 105})
    findings, closed = lw.compare(old, gone)
    assert findings == [] and closed == [{"listener": "udp:5353", "programs": ["/usr/sbin/avahi-daemon"]}]


# ------------------------------------------------------------- baseline files

def test_baseline_check_and_accept_files(tmp_path, monkeypatch):
    root = fake_proc(tmp_path / "root", BASE_SOCKETS, BASE_PROCESSES)
    manifest = tmp_path / "conf" / "listeners.json"
    with pytest.raises(lw.ListenerError, match="run megalodon listeners baseline"):
        lw.check(manifest, root=root)
    result = lw.baseline(manifest, root=root)
    assert result["listeners"] == 3 and stat.S_IMODE(manifest.stat().st_mode) == 0o600
    assert b"curl" not in manifest.read_bytes(), "a client's socket is not recorded"
    with pytest.raises(lw.ListenerError, match="exists"):
        lw.baseline(manifest, root=root)
    assert lw.check(manifest, root=root)["findings"] == []
    newer = fake_proc(tmp_path / "root2", BASE_SOCKETS + [("tcp", "0.0.0.0", 8443, "0A", 900)],
                      {**BASE_PROCESSES, 900: ("/usr/bin/caddy", "caddy", [900])})
    assert [f["listener"] for f in lw.check(manifest, root=newer)["findings"]] == ["tcp:8443"]
    assert lw.accept(manifest, root=newer)["action"] == "accept"
    assert lw.check(manifest, root=newer)["findings"] == []
    os.chmod(manifest, 0o644)
    with pytest.raises(lw.ListenerError, match="mode-600"):
        lw.check(manifest, root=newer)
    os.chmod(manifest, 0o600)
    manifest.write_text("{}", encoding="utf-8")
    with pytest.raises(lw.ListenerError, match="unsupported format"):
        lw.check(manifest, root=newer)


@linux
def test_a_real_listener_is_found_with_its_program(tmp_path):
    manifest = tmp_path / "listeners.json"
    lw.baseline(manifest)
    with socket.socket() as server:
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        port = server.getsockname()[1]
        found = [f for f in lw.check(manifest)["findings"] if f["port"] == port]
    assert [(f["rule_id"], f["severity"], f["scope"]) for f in found] == [("NEW_LISTENER", "LOW", "loopback")]
    assert found[0]["programs"][0]["path"] == os.path.realpath(f"/proc/{os.getpid()}/exe")


def test_cli_exit_codes(tmp_path, monkeypatch, capsys):
    from megalodon.cli import main

    def code(*argv):
        with pytest.raises(SystemExit) as exit_:
            main(list(argv))
        return exit_.value.code
    manifest = str(tmp_path / "listeners.json")
    roots = iter([fake_proc(tmp_path / "r1", BASE_SOCKETS, BASE_PROCESSES)] * 2
                 + [fake_proc(tmp_path / "r2", BASE_SOCKETS + [("tcp", "0.0.0.0", 31337, "0A", 990)],
                              {**BASE_PROCESSES, 990: ("/bin/bash", "bash", [990])})])
    real = lw.snapshot
    monkeypatch.setattr(lw, "snapshot", lambda **_: real(root=next(roots)))
    assert code("listeners", "check", "--manifest", manifest) == 2
    assert code("listeners", "baseline", "--manifest", manifest) == 0
    assert code("listeners", "check", "--manifest", manifest) == 0
    capsys.readouterr()
    assert code("listeners", "check", "--manifest", manifest) == 1
    report = json.loads(capsys.readouterr().out)
    assert [(f["rule_id"], f["severity"]) for f in report["findings"]] == [("NEW_LISTENER", "HIGH")]


def test_new_reach_within_the_same_scope_is_exposure(tmp_path):
    base = [("tcp", "192.168.1.5", 8080, "0A", 301)]
    owner = {300: ("/usr/bin/caddy", "caddy", [301, 302, 303])}
    old = lw.snapshot(root=fake_proc(tmp_path / "old", base, owner))
    second = lw.snapshot(root=fake_proc(tmp_path / "second", base + [("tcp", "10.0.0.5", 8080, "0A", 302)], owner))
    found = by_key(lw.compare(old, second)[0])[("LISTENER_EXPOSED", "tcp:8080")]
    assert found["scope"] == "specific" and found["detail"]["added_addresses"] == ["10.0.0.5:8080"]
    v4 = [("tcp", "0.0.0.0", 8080, "0A", 301)]
    wide = lw.snapshot(root=fake_proc(tmp_path / "v4", v4, owner))
    both = lw.snapshot(root=fake_proc(tmp_path / "v6", v4 + [("tcp6", "::", 8080, "0A", 302)], owner))
    assert by_key(lw.compare(wide, both)[0])[("LISTENER_EXPOSED", "tcp:8080")]["detail"]["added_addresses"] == \
        ["[::]:8080"], "IPv6 added next to an IPv4 wildcard"
    covered = lw.snapshot(root=fake_proc(tmp_path / "covered", v4 + [("tcp", "192.168.1.5", 8080, "0A", 303)], owner))
    assert lw.compare(wide, covered)[0] == [], "an address the IPv4 wildcard already covered"
    local = lw.snapshot(root=fake_proc(tmp_path / "local", v4 + [("tcp", "127.0.0.1", 8080, "0A", 303)], owner))
    assert lw.compare(wide, local)[0] == []


def test_a_port_with_some_ownerless_sockets_is_a_gap(tmp_path):
    sockets = [("tcp", "0.0.0.0", 8080, "0A", 401), ("tcp6", "::", 8080, "0A", 402)]
    snap = lw.snapshot(root=fake_proc(tmp_path / "p", sockets, {400: ("/usr/bin/caddy", "caddy", [401])}))
    assert snap["listeners"]["tcp:8080"]["owners_known"] is False
    assert snap["gaps"] == ["some sockets have no visible owner on tcp:8080; a change of owner is not checked there"]


def test_a_truncated_address_list_is_not_proof_of_new_reach(tmp_path, monkeypatch):
    monkeypatch.setattr(lw, "MAX_ADDRESSES", 4)
    owner = {500: ("/usr/bin/caddy", "caddy", list(range(501, 507)))}
    five = [("tcp", f"10.0.0.{i}", 8080, "0A", 500 + i) for i in range(1, 6)]
    old = lw.snapshot(root=fake_proc(tmp_path / "old", five, owner))
    assert old["listeners"]["tcp:8080"]["addresses_complete"] is False
    narrowed = lw.snapshot(root=fake_proc(tmp_path / "narrow", five[1:], owner))
    assert lw.compare(old, narrowed)[0] == [], "an address that only moved into view is not new reach"
    complete = lw.snapshot(root=fake_proc(tmp_path / "complete", five[:3], owner))
    grown = lw.snapshot(root=fake_proc(tmp_path / "grown", five[:3] + [("tcp", "10.0.0.9", 8080, "0A", 506)], owner))
    assert by_key(lw.compare(complete, grown)[0])[("LISTENER_EXPOSED", "tcp:8080")]["detail"]["added_addresses"] == \
        ["10.0.0.9:8080"]
    legacy = {"listeners": {"tcp:8080": {k: v for k, v in old["listeners"]["tcp:8080"].items()
                                         if k != "addresses_complete"}}}
    legacy["listeners"]["tcp:8080"]["addresses"] = [f"10.0.0.{i}:8080" for i in range(10, 26)]
    assert lw.compare(legacy, grown)[0] == [], "a 16-address legacy baseline may have been truncated"


def test_an_outgoing_range_udp_port_counts_when_its_owner_is_a_sign(tmp_path):
    # 45000 is in the outgoing range: a client's port, unless a shell, a relay tool or a dropped program holds it.
    owners = {
        900: ("/tmp/.x/udpd", "udpd", [900], 45100),                   # run from a temporary folder
        910: ("/usr/bin/dash", "sh", [910], 45200),                    # a shell
        920: ("/usr/bin/socat", "socat", [920], 45300),                # a relay tool
        930: ("/usr/lib/firefox/firefox", "firefox", [930], 45400),    # an ordinary client
    }
    sockets = [("udp", "0.0.0.0", port, "07", pid) for pid, (_e, _c, _i, port) in owners.items()]
    sockets.append(("udp", "0.0.0.0", 45500, "07", 940))               # nobody readable holds it
    new = state(tmp_path, "udp", sockets, {pid: owner[:3] for pid, owner in owners.items()})
    old = state(tmp_path, "base")
    found = {f["listener"]: f for f in lw.compare(old, new)[0]}
    assert set(found) == {"udp:45100", "udp:45200", "udp:45300"}
    assert {f["severity"] for f in found.values()} == {"HIGH"}
    assert "udp:45000" not in new["listeners"], "avahi's own outgoing-range socket is still a client"


@linux
def test_a_real_dropped_program_holding_an_outgoing_range_udp_port_is_found(tmp_path):
    low, high = lw._ephemeral("/")
    # Port 0: the kernel picks a free port from its outgoing range, whatever that range is here.
    holder = (
        "import socket, time\n"
        "s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n"
        "s.bind(('127.0.0.1', 0))\n"
        "print(s.getsockname()[1], flush=True)\n"
        "time.sleep(30)\n")
    dropped = tmp_path / "updater"                       # a copy of the interpreter, run from a temporary folder
    shutil.copy2(os.path.realpath(sys.executable), dropped)
    if not str(dropped).startswith(("/tmp/", "/var/tmp/", "/dev/shm/")):
        pytest.skip("the test folder is not a temporary folder here")
    held, children = {}, []
    try:
        for name, program in (("plain", sys.executable), ("dropped", str(dropped))):
            child = subprocess.Popen([program, "-c", holder], stdout=subprocess.PIPE,
                                     text=True, env=dict(os.environ, PYTHONHOME=sys.base_prefix))   # its library
            children.append(child)
            held[name] = (child, int(child.stdout.readline()))
            assert low <= held[name][1] <= high, "a port the kernel picked is in its outgoing range"
        listeners = lw.snapshot(all_namespaces=False)["listeners"]
    finally:
        for child in children:
            child.kill()
            child.wait()
    assert f"udp:{held['plain'][1]}" not in listeners, "an ordinary program's outgoing-range UDP socket is a client"
    found = listeners[f"udp:{held['dropped'][1]}"]
    assert [p["path"] for p in found["programs"]] == [str(dropped)] and "temporary" in found["programs"][0]["flags"]



@linux
def test_a_real_temporary_script_holding_an_outgoing_range_udp_port_is_found(tmp_path):
    """The installed interpreter runs a script file from a temporary folder: its port is a backdoor's, not a client's."""
    script = tmp_path / "updater.py"
    script.write_text("import socket, time\n"
                      "s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n"
                      "s.bind(('127.0.0.1', 0))\n"
                      "print(s.getsockname()[1], flush=True)\n"
                      "time.sleep(30)\n")
    if not str(script).startswith(("/tmp/", "/var/tmp/", "/dev/shm/")):
        pytest.skip("the test folder is not a temporary folder here")
    child = subprocess.Popen([sys.executable, str(script)], stdout=subprocess.PIPE, text=True)
    try:
        port = int(child.stdout.readline())
        listeners = lw.snapshot(all_namespaces=False)["listeners"]
    finally:
        child.kill()
        child.wait()
    program = listeners[f"udp:{port}"]["programs"][0]
    assert program["flags"] == ["temporary_script"] and program["script"] == str(script)

def test_one_hidden_process_is_said_as_one(tmp_path, monkeypatch):
    (tmp_path / "proc/400").mkdir(parents=True)                         # another account's: no fd folder to list
    monkeypatch.setattr(lw.os, "geteuid", lambda: 1000)
    assert lw._owners(str(tmp_path), set())[1] == [
        "1 process of other accounts is not visible; run as root to see every owner"]
    (tmp_path / "proc/401").mkdir()
    assert lw._owners(str(tmp_path), set())[1] == [
        "2 processes of other accounts are not visible; run as root to see every owner"]


# ------------------------------------------------------------- AI services

def test_an_ai_server_on_every_interface_is_reported_even_in_the_baseline(tmp_path):
    ollama = {700: ("/usr/local/bin/ollama", "ollama", [701])}
    wide = state(tmp_path, "wide", [("tcp", "0.0.0.0", 11434, "0A", 701)], ollama)
    findings, _ = lw.compare(wide, wide)
    assert [(f["rule_id"], f["listener"], f["severity"]) for f in findings] == [
        ("AI_SERVICE_EXPOSED", "tcp:11434", "MEDIUM")]
    assert findings[0]["detail"]["service"] == "Ollama" and findings[0]["detail"]["recognized_by"] == "program"
    assert findings[0]["techniques"] == ["T1133"]


@pytest.mark.parametrize("address", ["127.0.0.1", "10.20.30.1"])
def test_an_ai_server_on_loopback_or_one_chosen_address_is_not_reported(tmp_path, address):
    ollama = {700: ("/usr/local/bin/ollama", "ollama", [701])}
    bound = state(tmp_path, "bound", [("tcp", address, 11434, "0A", 701)], ollama)
    assert lw.compare(bound, bound)[0] == []


def test_a_known_ai_port_held_by_another_program_is_only_a_hint(tmp_path):
    other = {700: ("/usr/bin/python3", "python3", [701])}
    wide = state(tmp_path, "wide", [("tcp6", "::", 1234, "0A", 701)], other)
    (found,) = lw.compare(wide, wide)[0]
    assert found["severity"] == "LOW" and found["detail"]["recognized_by"] == "port"
    assert found["detail"]["service"] == "LM Studio"


def test_an_ai_server_by_name_on_any_port(tmp_path):
    llama = {700: ("/opt/llama.cpp/llama-server", "llama-server", [701])}
    wide = state(tmp_path, "wide", [("tcp", "0.0.0.0", 8080, "0A", 701)], llama)
    (found,) = lw.compare(wide, wide)[0]
    assert found["severity"] == "MEDIUM" and found["detail"]["service"] == "llama.cpp server"


def test_new_exposure_of_an_ai_server_reports_both(tmp_path):
    ollama = {700: ("/usr/local/bin/ollama", "ollama", [701])}
    local = state(tmp_path, "local", [("tcp", "127.0.0.1", 11434, "0A", 701)], ollama)
    wide = state(tmp_path, "wide", [("tcp", "0.0.0.0", 11434, "0A", 701)], ollama)
    assert {f["rule_id"] for f in lw.compare(local, wide)[0]} == {"LISTENER_EXPOSED", "AI_SERVICE_EXPOSED"}


def test_adb_on_every_interface_is_reported(tmp_path):
    adbd = {700: ("/system/bin/adbd", "adbd", [701])}
    wide = state(tmp_path, "wide", [("tcp", "0.0.0.0", 5555, "0A", 701)], adbd)
    (found,) = lw.compare(wide, wide)[0]
    assert (found["rule_id"], found["severity"], found["detail"]["recognized_by"]) == ("ADB_EXPOSED", "HIGH", "program")
    hint = state(tmp_path, "hint", [("tcp", "0.0.0.0", 5555, "0A", 701)],
                 {700: ("/usr/bin/qemu-system-x86_64", "qemu-system-x86", [701])})
    (found,) = lw.compare(hint, hint)[0]
    assert (found["rule_id"], found["severity"]) == ("ADB_EXPOSED", "LOW")
    local = state(tmp_path, "local", [("tcp", "127.0.0.1", 5555, "0A", 701)], adbd)
    assert lw.compare(local, local)[0] == []


def test_exposure_is_checked_against_listeners_a_baseline_cannot_compare():
    entry = dict(protocol="tcp", port=11434, scope="all", addresses=["0.0.0.0:11434"], addresses_complete=True,
                 programs=[{"path": "/usr/bin/ollama", "name": "ollama"}], owners_known=True, where=["c1"])
    old = dict(listeners={}, all_namespaces=False)
    new = dict(listeners={"container/tcp:11434": entry}, all_namespaces=True)
    assert [(f["rule_id"], f["listener"]) for f in lw.compare(old, new)[0]] == [
        ("AI_SERVICE_EXPOSED", "container/tcp:11434")]
