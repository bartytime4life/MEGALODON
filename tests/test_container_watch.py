"""Containers: escapes, privileged and exposed containers, escape hooks and runtime exposures, from a stand-in /proc."""
from __future__ import annotations

import json
import os
import shutil
import socket
import threading

import pytest

from megalodon import container_watch as cw
from megalodon import response_engine as re_

WEB, TOOLS, ROOTLESS = "a" * 64, "b" * 64, "c" * 64
DEFAULT_CAPS = 0x00000000A80425FB          # Docker's default set
EVERYTHING = (1 << 41) - 1                 # cap_last_cap 40
HOST_NS = dict(mnt="mnt:[1]", pid="pid:[2]", net="net:[3]", user="user:[4]")
HOST_MOUNTS = ("22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n"
               "25 22 0:25 / /run rw,nosuid shared:5 - tmpfs tmpfs rw\n")
OWN_ROOT = "100 99 0:50 / / rw,relatime - overlay overlay rw\n" \
           "101 100 8:1 /var/lib/docker/containers/x/hosts /etc/hosts rw,relatime - ext4 /dev/sda1 rw\n"


def process(root, pid, *, cgroup, ns, exe, caps=DEFAULT_CAPS, seccomp="2", mountinfo=OWN_ROOT, comm=None,
            start=5000):
    base = root / "proc" / str(pid)
    (base / "ns").mkdir(parents=True)
    for kind, value in ns.items():
        os.symlink(value, base / "ns" / kind)
    os.symlink(exe, base / "exe")
    (base / "cgroup").write_text(cgroup + "\n")
    (base / "status").write_text(f"Name:\tx\nCapEff:\t{caps:016x}\nSeccomp:\t{seccomp}\n")
    (base / "mountinfo").write_text(mountinfo)
    (base / "comm").write_text((comm or os.path.basename(exe)) + "\n")
    (base / "stat").write_text(f"{pid} (x) S 1 " + " ".join(["0"] * 17) + f" {start} 0 0\n")


def in_container(ident, number, **ns):
    own = dict(mnt=f"mnt:[{number}]", pid=f"pid:[{number + 1}]", net=f"net:[{number + 2}]", user=HOST_NS["user"])
    own.update(ns)
    return dict(cgroup=f"0::/system.slice/docker-{ident}.scope", ns=own)


@pytest.fixture
def root(tmp_path):
    base = tmp_path / "root"
    process(base, 1, cgroup="0::/init.scope", ns=HOST_NS, exe="/usr/lib/systemd/systemd", caps=EVERYTHING,
            mountinfo=HOST_MOUNTS)
    process(base, 300, exe="/usr/sbin/nginx", **in_container(WEB, 10))
    (base / "proc/sys/kernel").mkdir(parents=True)
    (base / "proc/sys/kernel/cap_last_cap").write_text("40\n")
    (base / "proc/sys/kernel/core_pattern").write_text("|/usr/share/apport/apport -p%p -s%s\n")
    (base / "proc/sys/kernel/modprobe").write_text("/sbin/modprobe\n")
    (base / "usr/share/apport").mkdir(parents=True)
    (base / "usr/share/apport/apport").write_text("")
    (base / "sys/fs/cgroup/memory").mkdir(parents=True)
    (base / "sys/fs/cgroup/memory/release_agent").write_text("\n")
    (base / "etc").mkdir()
    (base / "etc/group").write_text("root:x:0:\ndocker:x:999:alice\n")
    return base


def names(*pairs):
    return lambda: [dict(Id=ident, Names=[f"/{name}"], Image=image) for ident, name, image in pairs]


API = names((WEB, "web", "nginx:1.27"), (TOOLS, "tools", "alpine:3"))


def rules(report):
    return sorted((f["rule_id"], f["subject"]) for f in report["findings"])


def test_a_quiet_host_and_containers_that_gain_ways_out(root, tmp_path):
    manifest = tmp_path / "containers.json"
    result = cw.baseline(manifest, root=str(root), api=API)
    assert result["findings"] == [] and oct(manifest.stat().st_mode & 0o777) == "0o600"
    assert result["containers"] == [dict(container="docker:web", runtime="docker", image="nginx:1.27", risks=[])]
    assert cw.check(manifest, api=API)["findings"] == []
    # A new container: privileged, in the host's process namespace, with the host's root and the Docker socket.
    process(root, 400, exe="/bin/sh", caps=EVERYTHING, seccomp="0",
            mountinfo=OWN_ROOT + "102 100 8:1 / /host rw - ext4 /dev/sda1 rw\n"
                                 "103 100 0:25 /docker.sock /var/run/docker.sock rw - tmpfs tmpfs rw\n",
            **in_container(TOOLS, 20, pid=HOST_NS["pid"]))
    # The known one gains a capability that is a way out, and loses seccomp.
    (root / "proc/300/status").write_text(f"CapEff:\t{DEFAULT_CAPS | 1 << 21:016x}\nSeccomp:\t0\n")
    report = cw.check(manifest, api=API)
    assert rules(report) == [
        ("CONTAINER_DANGEROUS_CAPABILITY", "container:docker:web:cap:SYS_ADMIN"),
        ("CONTAINER_HOST_PATH_MOUNTED", "container:docker:tools:mount:/"),
        ("CONTAINER_HOST_PID", "container:docker:tools:host_pid"),
        ("CONTAINER_PRIVILEGED", "container:docker:tools:privileged"),
        ("CONTAINER_RUNTIME_SOCKET", "container:docker:tools:socket:/run/docker.sock"),
        ("CONTAINER_UNCONFINED", "container:docker:web:seccomp_off")]
    assert report["added"] == ["docker:tools"]
    privileged = next(f for f in report["findings"] if f["rule_id"] == "CONTAINER_PRIVILEGED")
    assert privileged["detail"] == "docker:tools (alpine:3): privileged"
    assert privileged["evidence"]["processes"] == [dict(pid=400, start=5000, program="/bin/sh")]
    cw.accept(manifest, api=API)
    assert cw.check(manifest, api=API)["findings"] == []


def test_a_process_that_left_its_container_is_an_escape(root, tmp_path):
    manifest = tmp_path / "containers.json"
    cw.baseline(manifest, root=str(root), api=API)
    escaped = in_container(WEB, 10, mnt=HOST_NS["mnt"])
    process(root, 500, exe="/tmp/.x", start=777, **escaped)
    # Calling itself runc does not make a payload the runtime: names are the process's own to set.
    process(root, 502, exe="/tmp/runc", comm="runc", start=778, **escaped)
    # runc's own init step, from its sealed in-memory copy, is gone a moment later.
    process(root, 501, exe="/memfd:runc_cloned:/proc/self/exe (deleted)", comm="runc:[2:INIT]", **escaped)
    # A long-lived helper that really is the installed runtime file stays exempt.
    (root / "usr/bin").mkdir(parents=True)
    (root / "usr/bin/conmon").write_text("")
    process(root, 503, exe=str(root / "usr/bin/conmon"), comm="conmon", **escaped)
    settled = []
    report = cw.check(manifest, api=API, settle=lambda: (settled.append(1), shutil.rmtree(root / "proc/501")))
    assert settled == [1]
    assert rules(report) == [("CONTAINER_ESCAPE", "process:500"), ("CONTAINER_ESCAPE", "process:502")]
    finding = report["findings"][0]
    assert finding["severity"] == "CRITICAL" and f"docker:{WEB}" in finding["detail"]
    assert finding["evidence"]["processes"] == [dict(pid=500, start=777, program="/tmp/.x")]
    cw.accept(manifest, api=API, settle=lambda: None)
    assert [f["rule_id"] for f in cw.check(manifest, api=API, settle=lambda: None)["findings"]] == \
        ["CONTAINER_ESCAPE"] * 2, "never accepted"


def test_host_folders_on_a_btrfs_subvolume_are_recognized(root, tmp_path):
    # A Btrfs root is mounted from the subvolume /@, not from /.
    (root / "proc/1/mountinfo").write_text("22 1 0:31 /@ / rw,relatime shared:1 - btrfs /dev/sda2 rw,subvol=/@\n"
                                           "23 22 0:31 /@home /home rw,relatime shared:2 - btrfs /dev/sda2 rw\n")
    manifest = tmp_path / "containers.json"
    cw.baseline(manifest, root=str(root), api=API)
    process(root, 400, exe="/bin/sh", mountinfo=OWN_ROOT + "102 100 0:31 /@ /host rw - btrfs /dev/sda2 rw\n"
                                                          "103 100 0:31 /@/etc /cfg ro - btrfs /dev/sda2 rw\n"
                                                          "104 100 0:31 /@home /h rw - btrfs /dev/sda2 rw\n"
                                                          "105 100 0:31 /@/srv/data /data rw - btrfs /dev/sda2 rw\n",
            **in_container(TOOLS, 20))
    assert rules(cw.check(manifest, api=API)) == [
        ("CONTAINER_HOST_PATH_MOUNTED", "container:docker:tools:mount:/"),
        ("CONTAINER_HOST_PATH_MOUNTED", "container:docker:tools:mount:/etc (read-only)"),
        ("CONTAINER_HOST_PATH_MOUNTED", "container:docker:tools:mount:/home")]


def test_a_hook_that_appears_after_the_baseline_is_judged(root, tmp_path):
    manifest = tmp_path / "containers.json"
    cw.baseline(manifest, root=str(root), api=API)
    (root / "sys/fs/cgroup/rdma").mkdir()                          # a cgroup v1 hierarchy mounted later
    (root / "sys/fs/cgroup/rdma/release_agent").write_text("/tmp/payload\n")
    (root / "sys/fs/cgroup/pids").mkdir()
    (root / "sys/fs/cgroup/pids/release_agent").write_text("\n")
    assert rules(cw.check(manifest, api=API)) == [("ESCAPE_HOOK_SET", "hook:release_agent:rdma")]


@pytest.mark.parametrize("hook, value", [
    # `..` climbs out of the system folder the name starts in.
    ("proc/sys/kernel/modprobe", "/usr/bin/../../tmp/payload"),
    ("proc/sys/kernel/core_pattern", "|/usr/share/../../var/lib/docker/overlay2/x/diff/payload %P"),
    ("sys/fs/cgroup/memory/release_agent", "/lib/../tmp/payload"),
    # A link in a system folder to a program outside them.
    ("proc/sys/kernel/modprobe", "/usr/lib/helper"),
    ("proc/sys/kernel/core_pattern", "|/usr/lib/helper %P"),
    # modprobe and release_agent run their whole value as one path: `/usr/bin/true x`, not /usr/bin/true.
    ("proc/sys/kernel/modprobe", "/usr/bin/true x"),
    ("sys/fs/cgroup/memory/release_agent", "/usr/bin/true --help"),
])
def test_a_hook_is_judged_by_the_program_the_kernel_runs(root, tmp_path, hook, value):
    manifest = tmp_path / "containers.json"
    cw.baseline(manifest, root=str(root), api=API)
    (root / "tmp").mkdir()
    (root / "tmp/payload").write_text("")
    (root / "var/lib/docker/overlay2/x/diff").mkdir(parents=True)
    (root / "var/lib/docker/overlay2/x/diff/payload").write_text("")
    (root / "usr/bin").mkdir(parents=True)
    (root / "usr/bin/true").write_text("")
    (root / "usr/lib").mkdir(parents=True)
    os.symlink("../../tmp/payload", root / "usr/lib/helper")
    (root / hook).write_text(value + "\n")
    found = [(f["severity"], f["rule_id"]) for f in cw.check(manifest, api=API)["findings"]]
    assert found == [("CRITICAL", "ESCAPE_HOOK_SET")]


def test_a_hook_in_a_system_folder_through_a_link_or_dots_is_still_a_system_program(root, tmp_path):
    manifest = tmp_path / "containers.json"
    cw.baseline(manifest, root=str(root), api=API)
    # Merged /usr: /sbin is a link to usr/sbin, and modprobe a link to kmod.
    (root / "usr/sbin").mkdir(parents=True)
    (root / "usr/bin").mkdir(parents=True)
    (root / "usr/bin/kmod").write_text("")
    os.symlink("../bin/kmod", root / "usr/sbin/modprobe")
    os.symlink("usr/sbin", root / "sbin")
    (root / "proc/sys/kernel/modprobe").write_text("/usr/bin/../sbin/modprobe\n")
    found = [(f["severity"], f["rule_id"]) for f in cw.check(manifest, api=API)["findings"]]
    assert found == [("HIGH", "ESCAPE_HOOK_CHANGED")]


@pytest.mark.parametrize("value", [
    # The kernel cannot walk through a folder that is not there, nor through a file, to reach `..`.
    "/usr/absent/../bin/true",
    "/usr/bin/true/../true",
])
def test_a_hook_whose_path_the_kernel_cannot_walk_runs_nothing_the_host_has(root, tmp_path, value):
    manifest = tmp_path / "containers.json"
    cw.baseline(manifest, root=str(root), api=API)
    (root / "usr/bin").mkdir(parents=True)
    (root / "usr/bin/true").write_text("")
    (root / "proc/sys/kernel/modprobe").write_text(value + "\n")
    found = [(f["severity"], f["rule_id"], f["detail"]) for f in cw.check(manifest, api=API)["findings"]]
    # It leads nowhere, so where realpath would put it is not shown.
    assert found == [("CRITICAL", "ESCAPE_HOOK_SET", f"modprobe runs {value}")]


def test_rootless_containers_and_runtimes_without_names(root, tmp_path):
    manifest = tmp_path / "containers.json"
    cw.baseline(manifest, root=str(root))
    # Every capability, but inside its own user namespace: not the host's root.
    process(root, 600, exe="/usr/bin/podman-app", caps=EVERYTHING,
            cgroup=f"0::/user.slice/user-1000.slice/libpod-{ROOTLESS}.scope",
            ns=dict(mnt="mnt:[30]", pid="pid:[31]", net="net:[32]", user="user:[33]"))
    # A Kubernetes pod sharing the host's network.
    process(root, 601, exe="/usr/bin/agent", cgroup="0::/kubepods.slice/kubepods-pod1.slice/cri-containerd-"
            + "d" * 64 + ".scope", ns=dict(mnt="mnt:[40]", pid="pid:[41]", net=HOST_NS["net"], user=HOST_NS["user"]))
    report = cw.check(manifest)
    assert rules(report) == [("CONTAINER_HOST_NETWORK", "container:containerd:dddddddddddd:host_net")]
    assert sorted(report["added"]) == ["containerd:dddddddddddd", "podman:cccccccccccc"]


def test_escape_hooks_the_runtime_api_open_sockets_and_root_groups(root, tmp_path):
    manifest = tmp_path / "containers.json"
    assert cw.baseline(manifest, root=str(root), api=API)["findings"] == []
    (root / "proc/sys/kernel/core_pattern").write_text("|/var/lib/docker/overlay2/x/diff/payload %P\n")
    (root / "sys/fs/cgroup/memory/release_agent").write_text("/tmp/.agent\n")      # exists, but not a system folder
    (root / "tmp").mkdir()
    (root / "tmp/.agent").write_text("")
    (root / "proc/sys/kernel/modprobe").write_text("/usr/sbin/modprobe\n")
    (root / "usr/sbin").mkdir(parents=True)
    (root / "usr/sbin/modprobe").write_text("")
    (root / "etc/group").write_text("root:x:0:\ndocker:x:999:alice,mallory\n")
    (root / "proc/net").mkdir()
    (root / "proc/net/tcp").write_text(
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
        "   0: 00000000:0947 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 4242 1\n")
    (root / "run").mkdir()
    server = socket.socket(socket.AF_UNIX)
    server.bind(str(root / "run/docker.sock"))
    os.chmod(root / "run/docker.sock", 0o666)
    try:
        report = cw.check(manifest, api=API)
    finally:
        server.close()
    assert [(f["severity"], f["rule_id"], f["subject"]) for f in report["findings"]] == [
        ("CRITICAL", "RUNTIME_SOCKET_WORLD_WRITABLE", "file:/run/docker.sock"),
        ("CRITICAL", "ESCAPE_HOOK_SET", "hook:core_pattern"), ("CRITICAL", "ESCAPE_HOOK_SET", "hook:release_agent:memory"),
        ("CRITICAL", "RUNTIME_API_EXPOSED", "listener:0.0.0.0:2375"),
        ("HIGH", "RUNTIME_GROUP_MEMBER_ADDED", "account:mallory"), ("HIGH", "ESCAPE_HOOK_CHANGED", "hook:modprobe")]


def test_names_come_from_the_docker_socket_with_a_read_only_request(root, tmp_path):
    (root / "run").mkdir()
    path = root / "run/docker.sock"
    server = socket.socket(socket.AF_UNIX)
    server.bind(str(path))
    server.listen(1)
    asked = []

    def answer():
        conn, _ = server.accept()
        with conn:
            asked.append(conn.recv(4096))
            body = json.dumps([dict(Id=WEB, Names=["/web"], Image="nginx:1.27")]).encode()
            conn.sendall(b"HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n" + body)

    thread = threading.Thread(target=answer)
    thread.start()
    try:
        state = cw.snapshot(root=str(root))
    finally:
        thread.join(5)
        server.close()
    assert list(state["containers"]) == ["docker:web"] and state["containers"]["docker:web"]["image"] == "nginx:1.27"
    assert asked and asked[0].startswith(b"GET /containers/json HTTP/1.0\r\n")


def test_findings_become_shadow_decisions_and_the_cli(root, tmp_path, capsys, monkeypatch):
    manifest = tmp_path / "containers.json"
    cw.baseline(manifest, root=str(root), api=API)
    process(root, 500, exe="/tmp/.x", start=777, **in_container(WEB, 10, mnt=HOST_NS["mnt"]))
    process(root, 400, exe="/bin/sh", caps=EVERYTHING, **in_container(TOOLS, 20))
    signals = re_.container_signals(cw.check(manifest, api=API, settle=lambda: None))
    policy = tmp_path / "policy.toml"
    re_.write_default_policy(policy)
    re_.run(policy_path=policy, ledger=tmp_path / "ledger.jsonl", state_path=tmp_path / "state.json",
            signals=signals, protected=set())
    decisions = [json.loads(line) for line in (tmp_path / "ledger.jsonl").read_text().splitlines()]
    assert {d["playbook"] for d in decisions} == {"container-escape", "container-exposure"}
    assert any(a["action"] == "suspend_process" and a["target"] == "500@777:/tmp/.x" and a["status"] == "would_apply"
               for d in decisions for a in d["actions"])
    from megalodon.cli import main
    monkeypatch.setattr(cw, "_names", lambda root, api: {WEB: ("web", "nginx:1.27"), TOOLS: ("tools", "alpine:3")})
    with pytest.raises(SystemExit) as exit_:
        main(["containers", "check", "--manifest", str(manifest)])
    assert exit_.value.code == 1
    assert {f["rule_id"] for f in json.loads(capsys.readouterr().out)["findings"]} == {
        "CONTAINER_ESCAPE", "CONTAINER_PRIVILEGED"}


def test_an_account_whose_own_group_is_docker_is_a_member(root, tmp_path):
    manifest = tmp_path / "containers.json"
    (root / "etc/passwd").write_text("root:x:0:0::/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\n"
                                     "svc:x:998:998::/srv:/usr/sbin/nologin\n")
    (root / "etc/group").write_text("root:x:0:\ndocker:x:999:alice\nsvc:x:998:\n")
    cw.baseline(manifest, root=str(root), api=API)
    assert json.loads(manifest.read_text())["primary_groups"] == {}
    # Not listed in /etc/group at all: its own group in /etc/passwd is docker's.
    (root / "etc/passwd").write_text("root:x:0:0::/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\n"
                                     "svc:x:998:999::/srv:/usr/sbin/nologin\n")
    report = cw.check(manifest, api=API)
    (finding,) = [f for f in report["findings"] if f["rule_id"] == "RUNTIME_GROUP_MEMBER_ADDED"]
    assert (finding["subject"], finding["group"]) == ("account:svc", "docker")
    assert finding["detail"] == "svc now has the docker group as its own (primary) group"
    cw.accept(manifest, api=API)
    assert json.loads(manifest.read_text())["groups"]["docker"] == ["alice", "svc"]
    assert [f for f in cw.check(manifest, api=API)["findings"] if f["rule_id"] == "RUNTIME_GROUP_MEMBER_ADDED"] == []


PASSWD = "root:x:0:0:root:/root:/bin/sh\nalice:x:1000:1000::/home/alice:/bin/sh\nbob:x:1001:1001::/home/bob:/bin/sh\n"
GROUP = "root:x:0:\nalice:x:1000:\nbob:x:1001:\n"


# Each as glibc 2.39 gave alice her groups (`id alice` in a chroot holding only these files).
@pytest.mark.parametrize("group, passwd, docker, primary", [
    ("docker:x:999:alice\n", PASSWD, ["alice"], []),
    ("  docker:x:999:alice\n", PASSWD, ["alice"], []),                       # white space before the line
    ("docker:x:999:bob, alice\n", PASSWD, ["alice", "bob"], []),             # and before a member
    ("docker:x:999:\nstaff2:x:999:alice\n", PASSWD, ["alice"], []),          # another name, docker's ID
    ("docker:x:999:\n#docker:x:999:alice\n", PASSWD, ["alice"], []),         # initgroups reads `#` lines too
    ("docker:x: 999:\nstaff2:x:999:alice\n", PASSWD, ["alice"], []),         # an ID read as strtoul reads it
    ("docker:x:999:\n", PASSWD.replace(":1000:1000:", ":1000:0999:"), ["alice"], ["alice"]),
    ("docker:x:999:\n", PASSWD.replace(":1000:1000:", ":1000:+999:"), ["alice"], ["alice"]),
    ("docker:x:999:\ndocker:x:1234:alice\n", PASSWD, [], []),                # the socket's group is the first one
    ("docker:x:999:alice\r\n", PASSWD, ["alice\r"], []),                     # not alice: `\r` is in the name
    ("docker:x:999\nstaff2:x:999:alice\n", PASSWD, ["alice"], []),           # no member field
    ("docker:x:abc:alice\n", PASSWD, [], None),                                # a line glibc rejects
])
def test_runtime_group_members_are_the_accounts_glibc_gives_its_id(tmp_path, group, passwd, docker, primary):
    (tmp_path / "etc").mkdir()
    (tmp_path / "etc/group").write_text(GROUP + group)
    (tmp_path / "etc/passwd").write_text(passwd)
    members, primaries = cw._group_members(str(tmp_path))
    assert members.get("docker") == (docker if primary is not None else None)
    assert primaries.get("docker", []) == (primary or [])


# As glibc 2.39 read each in a chroot: it rejects an ID past 32 bits or below zero (but -0), not wrapping or clamping
# it, so a later line is the group's or the account's; and it reads past any number of leading zeros.
@pytest.mark.parametrize("group, passwd, docker, primary", [
    ("docker:x:4294967296:bob\ndocker:x:999:alice\n", PASSWD, ["alice"], []),
    ("docker:x:-1:bob\ndocker:x:999:alice\n", PASSWD, ["alice"], []),
    ("docker:x:4294967295:bob\ndocker:x:999:alice\n", PASSWD, ["bob"], []),
    (f"docker:x:{'9' * 4301}:bob\ndocker:x:999:alice\n", PASSWD, ["alice"], []),
    (f"docker:x:{'0' * 5000}999:\nstaff2:x:999:alice\n", PASSWD, ["alice"], []),
    ("docker:x:999:\n", PASSWD.replace(":1000:1000:", ":1000:-1:") + "alice:x:1000:999::/home/alice:/bin/sh\n",
     ["alice"], ["alice"]),
    ("docker:x:999:\n", PASSWD.replace(":1000:1000:", f":1000:{'0' * 5000}999:"), ["alice"], ["alice"]),
], ids=["past-32-bits", "negative", "32-bit-max", "long", "zeros", "negative-primary", "zeros-primary"])
def test_ids_glibc_rejects_are_not_wrapped_or_clamped(tmp_path, group, passwd, docker, primary):
    (tmp_path / "etc").mkdir()
    (tmp_path / "etc/group").write_text(GROUP + group)
    (tmp_path / "etc/passwd").write_text(passwd)
    members, primaries = cw._group_members(str(tmp_path))
    assert members.get("docker") == docker
    assert primaries.get("docker", []) == primary


@pytest.mark.parametrize("number", ["\u00b2", "\u0664", "1" * 5000, "4294967296"],
                         ids=["superscript", "arabic-indic", "5000-digits", "past-32-bits"])
def test_a_number_glibc_cannot_read_names_nobody(tmp_path, number):
    (tmp_path / "etc").mkdir()
    (tmp_path / "etc/passwd").write_text(PASSWD + f"odd:x:{number}:1000::/:/bin/sh\n")
    (tmp_path / "etc/group").write_text(GROUP + f"odd:x:{number}:\n")
    assert cw._ids(str(tmp_path)) == ({0: "root", 1000: "alice", 1001: "bob"}, {0: "root", 1000: "alice", 1001: "bob"})


def test_a_member_given_the_group_on_a_commented_line_is_reported(root, tmp_path):
    manifest = tmp_path / "containers.json"
    (root / "etc/passwd").write_text(PASSWD)
    (root / "etc/group").write_text(GROUP + "docker:x:999:\n")
    cw.baseline(manifest, root=str(root), api=API)
    (root / "etc/group").write_text(GROUP + "docker:x:999:\n#docker:x:999:alice\n")
    (finding,) = [f for f in cw.check(manifest, api=API)["findings"] if f["rule_id"] == "RUNTIME_GROUP_MEMBER_ADDED"]
    assert (finding["subject"], finding["group"]) == ("account:alice", "docker")


def test_a_baseline_from_before_says_the_primary_group_is_first_checked_now(root, tmp_path):
    manifest = tmp_path / "containers.json"
    (root / "etc/passwd").write_text("root:x:0:0::/root:/bin/bash\nbuild:x:997:999::/srv:/bin/sh\n")
    (root / "etc/group").write_text("root:x:0:\ndocker:x:999:\n")
    cw.baseline(manifest, root=str(root), api=API)
    old = json.loads(manifest.read_text())
    old["groups"]["docker"] = []                       # as recorded before primary groups were read
    del old["primary_groups"]
    manifest.write_text(json.dumps(old))
    (finding,) = [f for f in cw.check(manifest, api=API)["findings"] if f["rule_id"] == "RUNTIME_GROUP_MEMBER_ADDED"]
    assert finding["detail"] == "build has the docker group as its own (primary) group (first checked now)"


ACL_USER_OBJ, ACL_USER, ACL_GROUP_OBJ, ACL_GROUP, ACL_MASK, ACL_OTHER = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20
ACL_ANY = 0xFFFFFFFF


def runtime_socket(root, mode=0o660):
    """A Unix socket at /run/docker.sock, as dockerd leaves it: rw for its owner and its group."""
    (root / "run").mkdir(exist_ok=True)
    server = socket.socket(socket.AF_UNIX)
    server.bind(str(root / "run/docker.sock"))
    os.chmod(root / "run/docker.sock", mode)
    return server


def set_acl(path, *named, mask=6):
    """`setfacl -m` with these named (tag, permissions, id) entries; skips where the file system keeps no ACLs."""
    import errno
    import struct
    entries = sorted([(ACL_USER_OBJ, 6, ACL_ANY), *named, (ACL_GROUP_OBJ, 6, ACL_ANY), (ACL_MASK, mask, ACL_ANY),
                      (ACL_OTHER, 0, ACL_ANY)])
    try:
        os.setxattr(path, "system.posix_acl_access",
                    struct.pack("<I", 2) + b"".join(struct.pack("<HHI", *entry) for entry in entries))
    except OSError as exc:
        if exc.errno not in (errno.ENOTSUP, errno.EOPNOTSUPP):
            raise
        pytest.skip(f"no POSIX ACLs here: {exc}")


@pytest.fixture
def accounts(root):
    """The socket's own group is docker, whatever group runs the test."""
    (root / "etc/passwd").write_text("root:x:0:0::/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\n"
                                     "bob:x:1001:1001::/home/bob:/bin/bash\n")
    (root / "etc/group").write_text(f"docker:x:{os.getgid()}:\nstaff:x:50:bob\n")
    return root


def control(report):
    return [(f["subject"], f["detail"]) for f in report["findings"] if f["rule_id"] == "RUNTIME_GROUP_MEMBER_ADDED"]


def test_an_account_a_runtime_sockets_acl_lets_write_controls_containers(accounts, tmp_path):
    """`setfacl -m u:alice:rw /var/run/docker.sock`: the mode's other bits stay 0, yet alice is as good as root."""
    manifest = tmp_path / "containers.json"
    server = runtime_socket(accounts)
    try:
        cw.baseline(manifest, root=str(accounts), api=API)
        set_acl(accounts / "run/docker.sock", (ACL_USER, 6, 1000))
        report = cw.check(manifest, api=API)
        assert control(report) == [("account:alice", "alice can write /run/docker.sock by its ACL")]
        (finding,) = [f for f in report["findings"] if f["rule_id"] == "RUNTIME_GROUP_MEMBER_ADDED"]
        assert finding["severity"] == "HIGH" and finding["sockets"] == ["/run/docker.sock"]
        assert not [f for f in report["findings"] if f["rule_id"] == "RUNTIME_SOCKET_WORLD_WRITABLE"]
        cw.accept(manifest, api=API)
        assert json.loads(manifest.read_text())["socket_access"] == {
            "/run/docker.sock": dict(users=["alice"], groups=[])}
        assert control(cw.check(manifest, api=API)) == []
        # A group the ACL names: its members, listed or by their own group, now control containers.
        set_acl(accounts / "run/docker.sock", (ACL_USER, 6, 1000), (ACL_GROUP, 6, 50))
        assert control(cw.check(manifest, api=API)) == [
            ("account:bob", "bob is in the staff group, which can now write /run/docker.sock")]
    finally:
        server.close()


def test_an_acl_entry_the_mask_cuts_to_reading_or_roots_own_is_not_control(accounts, tmp_path):
    manifest = tmp_path / "containers.json"
    server = runtime_socket(accounts)
    try:
        cw.baseline(manifest, root=str(accounts), api=API)
        set_acl(accounts / "run/docker.sock", (ACL_USER, 6, 1000), (ACL_GROUP, 6, 50), mask=4)
        assert control(cw.check(manifest, api=API)) == [], "the mask takes the write away"
        set_acl(accounts / "run/docker.sock", (ACL_USER, 4, 1000), (ACL_USER, 6, 0))
        assert control(cw.check(manifest, api=API)) == [], "only to read, and root's own"
        set_acl(accounts / "run/docker.sock", (ACL_USER, 6, 4242))
        assert control(cw.check(manifest, api=API)) == [
            ("account:4242", "4242 can write /run/docker.sock by its ACL")], "an account with no name, by number"
    finally:
        server.close()


def test_members_of_a_runtime_sockets_own_group_control_containers(root, tmp_path):
    """`dockerd -G users`, or SocketGroup=users: the socket's group is not docker, yet its members are root."""
    manifest = tmp_path / "containers.json"
    # alice's own group must differ from the socket's, whatever group runs the tests.
    (root / "etc/passwd").write_text("root:x:0:0::/root:/bin/bash\n"
                                     f"alice:x:1000:{os.getgid() + 1}::/home/alice:/bin/bash\n"
                                     f"carol:x:1002:{os.getgid()}::/home/carol:/bin/bash\n")
    (root / "etc/group").write_text(f"users:x:{os.getgid()}:alice,root\ndocker:x:999:\n")
    server = runtime_socket(root, 0o640)
    try:
        cw.baseline(manifest, root=str(root), api=API)
        assert json.loads(manifest.read_text())["socket_access"] == {}, "the group may only read"
        os.chmod(root / "run/docker.sock", 0o660)
        assert control(cw.check(manifest, api=API)) == [
            ("account:alice", "alice is in the users group, which can now write /run/docker.sock"),
            ("account:carol", "carol has the users group as its own (primary) group, which can now write "
                              "/run/docker.sock")], "root is root already"
        cw.accept(manifest, api=API)
        (root / "etc/group").write_text(f"users:x:{os.getgid()}:alice,dave\ndocker:x:999:\n")
        (finding,) = [f for f in cw.check(manifest, api=API)["findings"]
                      if f["rule_id"] == "RUNTIME_GROUP_MEMBER_ADDED"]
        assert (finding["subject"], finding["group"], finding["sockets"]) == (
            "account:dave", "users", ["/run/docker.sock"])
        assert finding["detail"] == "dave joined the users group, which can write /run/docker.sock"
        # A baseline from before the sockets' groups and ACLs were read says so, once.
        old = json.loads(manifest.read_text())
        del old["socket_access"], old["groups"]["users"]
        manifest.write_text(json.dumps(old))
        assert control(cw.check(manifest, api=API)) == [
            ("account:alice", "alice is in the users group, which can write /run/docker.sock (first checked now)"),
            ("account:carol", "carol has the users group as its own (primary) group, which can write "
                              "/run/docker.sock (first checked now)"),
            ("account:dave", "dave is in the users group, which can write /run/docker.sock (first checked now)")]
    finally:
        server.close()


def test_a_runtime_socket_acl_that_cannot_be_read_is_a_gap(accounts, tmp_path, monkeypatch):
    server = runtime_socket(accounts)
    try:
        monkeypatch.setattr(cw.posix_acl.os, "getxattr", lambda *a, **k: b"\x03\x00\x00\x00")
        state = cw.snapshot(root=str(accounts), api=API)
    finally:
        server.close()
    assert state["socket_access"] == {}
    assert "the ACL on /run/docker.sock cannot be read, so the accounts it lets control containers are not known" \
        in state["gaps"]


def test_an_accounts_own_acl_entry_comes_before_its_groups(root, tmp_path):
    """`setfacl -m u:alice:r` on a socket its group `users` can write: Linux reads alice's own entry first, so alice
    cannot write it. Taking that entry away lets alice in through the group, which is reported."""
    manifest = tmp_path / "containers.json"
    (root / "etc/passwd").write_text("root:x:0:0::/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\n"
                                     "bob:x:1001:1001::/home/bob:/bin/bash\n")
    (root / "etc/group").write_text(f"users:x:{os.getgid()}:alice,bob\ndocker:x:999:\n")
    server = runtime_socket(root)
    try:
        set_acl(root / "run/docker.sock", (ACL_USER, 4, 1000))
        cw.baseline(manifest, root=str(root), api=API)
        recorded = json.loads(manifest.read_text())
        assert recorded["socket_access"] == {"/run/docker.sock": dict(users=[], groups=["users"], limited=["alice"])}
        assert recorded["groups"]["users"] == ["bob"]
        set_acl(root / "run/docker.sock")
        assert control(cw.check(manifest, api=API)) == [
            ("account:alice", "alice is in the users group, which can write /run/docker.sock, and the ACL no longer "
                              "limits alice to reading")]
    finally:
        server.close()


# The mount point as the kernel writes it in mountinfo (seen with a bind mount in a scratch mount namespace): it
# escapes only a space, tab, newline and backslash, so these characters are in the line as they are.
@pytest.mark.parametrize("odd", ["\x1c", "\r", "\x85", "\v", "\f", "\u2028"])
def test_a_mount_point_with_a_line_break_python_knows_is_still_read(root, tmp_path, odd):
    manifest = tmp_path / "containers.json"
    cw.baseline(manifest, root=str(root), api=API)
    process(root, 400, exe="/bin/sh", **in_container(TOOLS, 20))
    (root / "proc/400/mountinfo").write_bytes((
        OWN_ROOT + f"102 100 8:1 / /host{odd}x rw - ext4 /dev/sda1 rw\n"
        f"103 100 0:25 /docker.sock /run/docker.sock{odd}x rw - tmpfs tmpfs rw\n").encode())
    assert rules(cw.check(manifest, api=API)) == [
        ("CONTAINER_HOST_PATH_MOUNTED", "container:docker:tools:mount:/"),
        ("CONTAINER_RUNTIME_SOCKET", "container:docker:tools:socket:/run/docker.sock")]
