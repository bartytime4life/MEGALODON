"""Hardening drift: weakened review checks, file capabilities and root's search path, from a stand-in root."""
from __future__ import annotations

import json
import os
import struct

import pytest

from megalodon import hardening_drift as hd
from megalodon import response_engine as re_


def cap_value(*bits, effective=True):
    permitted = sum(1 << b for b in bits)
    return struct.pack("<IIIII", 0x02000000 | int(effective), permitted & 0xFFFFFFFF, 0, permitted >> 32, 0)


SETUID, NET_RAW, BPF = 7, 13, 39


def reviewer(states):
    def review(root):
        return dict(checks=[dict(id=k, title=k.replace("_", " "), state=s, observed=o) for k, (s, o) in states.items()])
    return review


GOOD = dict(ptrace_scope=("pass", "1"), ssh_root_login=("pass", "prohibit-password"), auto_updates=("pass", "on"))


@pytest.fixture
def root(tmp_path, monkeypatch):
    # The account running the tests stands in for root: on CI it is an ordinary user.
    monkeypatch.setattr(hd, "TRUSTED_UID", os.getuid())
    monkeypatch.setattr(hd, "TRUSTED_GID", os.getgid())
    base = tmp_path / "root"
    for folder in ("usr/local/bin", "usr/bin", "opt/tools", "etc/sudoers.d"):
        (base / folder).mkdir(parents=True)
    os.chmod(base, 0o755)
    (base / "usr/bin/tool").write_text("")
    os.chmod(base / "usr/bin/tool", 0o755)
    (base / "etc/environment").write_text('PATH="/usr/local/bin:/usr/bin:/opt/tools"\n')
    (base / "etc/sudoers").write_text('Defaults\tsecure_path="/usr/local/bin:/usr/bin"\n')
    yield base
    # Run as root, the capabilities set here would stay on disk after the test: this machine's own hardening check
    # would then report them, and a stand-in that leads to root is not left lying in /tmp.
    for folder, _dirs, files in os.walk(base):
        for name in files:
            try:
                os.removexattr(os.path.join(folder, name), "security.capability", follow_symlinks=False)
            except OSError:
                pass


def rules(report):
    return sorted((f["severity"], f["rule_id"], f["subject"]) for f in report["findings"])


def test_capability_values_are_decoded():
    assert hd.capabilities(cap_value(SETUID, BPF)) == (["BPF", "SETUID"], True)
    assert hd.capabilities(cap_value(NET_RAW, effective=False)) == (["NET_RAW"], False)
    assert hd.capabilities(struct.pack("<III", 0x01000001, 1 << SETUID, 0)) == (["SETUID"], True)   # version 1
    assert hd.capabilities(b"\x00" * 4) is None


def test_weakened_checks_and_a_writable_search_path(root, tmp_path):
    manifest = tmp_path / "hardening.json"
    first = hd.baseline(manifest, root=str(root), review=reviewer(GOOD), budget=30)
    assert first["findings"] == [] and oct(manifest.stat().st_mode & 0o777) == "0o600"
    assert hd.check(manifest, review=reviewer(GOOD), budget=30)["findings"] == []
    weaker = dict(GOOD, ptrace_scope=("fail", "0"), ssh_root_login=("fail", "yes"), auto_updates=("review", "off"))
    os.chmod(root / "opt/tools", 0o777)                         # anyone can plant a program root will run
    os.chmod(root / "usr/bin/tool", 0o777)                      # anyone can change a program root runs
    (root / "etc/sudoers.d/dev").write_text('Defaults secure_path="/usr/bin:."\n')
    report = hd.check(manifest, review=reviewer(weaker), budget=30)
    assert rules(report) == [
        ("CRITICAL", "PATH_FOLDER_WRITABLE", "file:/opt/tools"), ("CRITICAL", "PROGRAM_WRITABLE", "file:/usr/bin/tool"),
        ("HIGH", "HARDENING_WEAKENED", "hardening:ptrace_scope"),
        ("HIGH", "HARDENING_WEAKENED", "hardening:ssh_root_login"),
        ("HIGH", "PATH_HAS_RELATIVE_ENTRY", "path:."),
        ("MEDIUM", "HARDENING_WEAKENED", "hardening:auto_updates")]
    weakened = next(f for f in report["findings"] if f["subject"] == "hardening:ptrace_scope")
    assert weakened["detail"] == "ptrace scope: 1 → 0 (pass → fail)"
    hd.accept(manifest, review=reviewer(weaker), budget=30)
    assert hd.check(manifest, review=reviewer(weaker), budget=30)["findings"] == []


def test_a_folder_above_a_search_path_folder_counts(root, tmp_path):
    manifest = tmp_path / "hardening.json"
    hd.baseline(manifest, root=str(root), review=reviewer(GOOD), budget=30)
    os.chmod(root / "opt", 0o777)                               # whoever can rename /opt/tools can swap it
    assert rules(hd.check(manifest, review=reviewer(GOOD), budget=30)) == [
        ("CRITICAL", "PATH_FOLDER_WRITABLE", "file:/opt")]


def test_a_folder_or_program_others_could_write_to_that_everyone_now_can_is_reported(root, tmp_path, monkeypatch):
    # The account's own group stands in for another one, as Debian's `staff` group owns /usr/local/bin.
    monkeypatch.setattr(hd, "TRUSTED_GID", os.getgid() + 1)
    os.chmod(root / "usr/local/bin", 0o775)
    os.chmod(root / "usr/bin/tool", 0o775)
    manifest = tmp_path / "hardening.json"
    hd.baseline(manifest, root=str(root), review=reviewer(GOOD), budget=30)
    assert hd.check(manifest, review=reviewer(GOOD), budget=30)["findings"] == []
    os.chmod(root / "usr/local/bin", 0o777)
    os.chmod(root / "usr/bin/tool", 0o777)
    report = hd.check(manifest, review=reviewer(GOOD), budget=30)
    assert rules(report) == [
        ("CRITICAL", "PATH_FOLDER_WRITABLE", "file:/usr/local/bin"),
        ("CRITICAL", "PROGRAM_WRITABLE", "file:/usr/bin/tool")]
    assert all(f"everyone (before: group {os.getgid()})" in f["detail"] for f in report["findings"])
    os.chmod(root / "usr/local/bin", 0o775)                    # back to what the baseline holds: nothing got wider
    os.chmod(root / "usr/bin/tool", 0o775)
    assert hd.check(manifest, review=reviewer(GOOD), budget=30)["findings"] == []
    hd.accept(manifest, review=reviewer(GOOD), budget=30)
    os.chmod(root / "usr/local/bin", 0o777)
    hd.accept(manifest, review=reviewer(GOOD), budget=30)
    os.chmod(root / "usr/local/bin", 0o775)                    # narrower than the baseline: not reported
    assert hd.check(manifest, review=reviewer(GOOD), budget=30)["findings"] == []


def _can_set_capabilities(path):
    try:
        os.setxattr(path, "security.capability", cap_value(NET_RAW))
        return True
    except OSError:
        return False


def test_file_capabilities_that_lead_to_root(root, tmp_path):
    probe = root / "usr/bin/tool"
    if not _can_set_capabilities(probe):
        pytest.skip("setting file capabilities needs root and a file system that keeps them")
    manifest = tmp_path / "hardening.json"
    first = hd.baseline(manifest, root=str(root), review=reviewer(GOOD), budget=30)
    assert first["findings"] == [] and first["file_capabilities"] == 1      # an ordinary ping-like capability
    (root / "tmp").mkdir()
    for path, bits in (("usr/bin/python3.12", (SETUID,)), ("tmp/x", (BPF,)), ("usr/local/bin/backup", (2,)),
                       ("usr/bin/mtr-packet", (NET_RAW,))):
        (root / path).write_text("")
        os.setxattr(root / path, "security.capability", cap_value(*bits))
    report = hd.check(manifest, review=reviewer(GOOD), budget=30)
    assert rules(report) == [
        ("CRITICAL", "FILE_CAPABILITY_BACKDOOR", "file:/tmp/x"),
        ("CRITICAL", "FILE_CAPABILITY_BACKDOOR", "file:/usr/bin/python3.12"),
        ("HIGH", "FILE_CAPABILITY_ADDED", "file:/usr/local/bin/backup"),
        ("MEDIUM", "FILE_CAPABILITY_CHANGED", "file:/usr/bin/mtr-packet")]
    assert next(f for f in report["findings"] if f["subject"] == "file:/usr/bin/python3.12")["detail"] == \
        "/usr/bin/python3.12 holds cap_setuid+ep"
    # A back door already there when the baseline is taken is reported then, not recorded as normal.
    again = hd.baseline(tmp_path / "second.json", root=str(root), review=reviewer(GOOD), budget=30)
    assert [f["subject"] for f in again["findings"]] == ["file:/tmp/x", "file:/usr/bin/python3.12"]


def test_a_home_full_of_files_does_not_hide_the_program_folders(root, monkeypatch):
    # Searched in directory order, a home could use the whole count before /usr was reached.
    for n in range(200):
        (root / "home/u/data" / f"d{n % 7}").mkdir(parents=True, exist_ok=True)
        (root / "home/u/data" / f"d{n % 7}" / f"f{n}").write_text("")
    (root / "aaa").mkdir()
    (root / "aaa/bulk").write_text("")
    real_getxattr = os.getxattr

    def getxattr(path, name, *, follow_symlinks=True):
        if str(path).endswith("/usr/bin/tool") and name == "security.capability":
            return cap_value(SETUID)
        return real_getxattr(path, name, follow_symlinks=follow_symlinks)
    monkeypatch.setattr(hd.os, "getxattr", getxattr)
    monkeypatch.setattr(hd, "MAX_FILES", 40)
    found, gaps = hd.file_capabilities(str(root), budget=30)
    assert "/usr/bin/tool" in found
    assert any(g.startswith("only part of the file system") for g in gaps)


def test_findings_become_shadow_decisions_and_the_cli(root, tmp_path, capsys, monkeypatch):
    manifest = tmp_path / "hardening.json"
    hd.baseline(manifest, root=str(root), review=reviewer(GOOD), budget=30)
    os.chmod(root / "opt/tools", 0o777)
    report = hd.check(manifest, review=reviewer(dict(GOOD, ssh_root_login=("fail", "yes"))), budget=30)
    policy = tmp_path / "policy.toml"
    re_.write_default_policy(policy)
    re_.run(policy_path=policy, ledger=tmp_path / "ledger.jsonl", state_path=tmp_path / "state.json",
            signals=re_.hardening_signals(report), protected=set())
    decisions = [json.loads(line) for line in (tmp_path / "ledger.jsonl").read_text().splitlines()]
    assert len(decisions) == 2 and {d["playbook"] for d in decisions} == {"hardening-drift"}
    from megalodon.cli import main
    from megalodon import hardening_review
    monkeypatch.setattr(hardening_review, "review", reviewer(dict(GOOD, ssh_root_login=("fail", "yes"))))
    with pytest.raises(SystemExit) as exit_:
        main(["hardening", "check", "--manifest", str(manifest)])
    assert exit_.value.code == 1
    assert {f["rule_id"] for f in json.loads(capsys.readouterr().out)["findings"]} == {
        "PATH_FOLDER_WRITABLE", "HARDENING_WEAKENED"}


def test_a_folder_root_s_shell_puts_on_path_by_any_command_is_checked(root, tmp_path):
    """Only a line that was `PATH=...` or `export PATH=...` was read: `[ -d /srv/bin ] && PATH=/srv/bin:$PATH`
    in root's .bashrc, which bash runs on every login, put a folder anyone can write to on root's search path
    unseen."""
    (root / "srv/bin").mkdir(parents=True)
    (root / "root").mkdir()
    (root / "root/.bashrc").write_text("[ -d /srv/bin ] && PATH=/srv/bin:$PATH   # site tools\n")
    manifest = tmp_path / "hardening.json"
    hd.baseline(manifest, root=str(root), review=reviewer(GOOD), budget=30)
    os.chmod(root / "srv/bin", 0o777)
    assert rules(hd.check(manifest, review=reviewer(GOOD), budget=30)) == [
        ("CRITICAL", "PATH_FOLDER_WRITABLE", "file:/srv/bin")]


# Each line was sourced by bash 5.2 with PATH=/base and HOME=/root; the folders are what it added to PATH.
@pytest.mark.parametrize("line, folders", [
    ('export PATH="/opt/a:$PATH"', ["/opt/a"]),
    ("PATH+=:/opt/b", ["/opt/b"]),
    ("[ -d / ] && PATH=/opt/c:$PATH", ["/opt/c"]),
    ("export LANG=C PATH=/opt/d", ["/opt/d"]),
    ("PATH=/opt/e true", []),                                   # PATH for that command alone
    ("PATH=/opt/f # x", ["/opt/f"]),
    ("# PATH=/opt/g", []),
    ('echo "#" >/dev/null; PATH=/opt/h', ["/opt/h"]),
    ("declare -x PATH=/opt/i", ["/opt/i"]),
    ("export \\\nPATH=/opt/j", ["/opt/j"]),
    ("if true; then PATH=/opt/k; fi", ["/opt/k"]),
    ("PATH='/opt/l'#x", ["/opt/l#x"]),
    ("typeset PATH=/opt/m", ["/opt/m"]),
    ("readonly PATH=/opt/n", ["/opt/n"]),
    ('test -d / || :; PATH="$HOME/bin:$PATH"', ["/root/bin"]),
    ("{ PATH=/opt/o; }", ["/opt/o"]),
    ("A=1 PATH=/opt/q", ["/opt/q"]),
    ("export -n X; export PATH=/opt/r", ["/opt/r"]),
    ("case x in x) PATH=/opt/u;; esac", ["/opt/u"]),
    ("PATH=`cat /etc/paths`", []),                              # built by a command: not known
    # A command substitution is one unknown part of its word; the known folders around it are still read.
    ("PATH=/opt/v:$(printf /usr/bin):/opt/w", ["/opt/v", "/opt/w"]),
    ("PATH=/opt/v:`printf /usr/bin`:/opt/w", ["/opt/v", "/opt/w"]),
    ('PATH=/opt/ac:"$(echo ")")"', ["/opt/ac"]),
    ("PATH=/opt/ae:$((1+(2))):/opt/af", ["/opt/ae", "/opt/af"]),
    # A backslash at the end of a comment, or in single quotes, does not continue the line; elsewhere it does.
    ("# site tools \\\nPATH=/opt/x:$PATH", ["/opt/x"]),
    ("PATH=/opt/y:\\\n/opt/z", ["/opt/y", "/opt/z"]),
    ("echo '\\\nPATH=/opt/ad' >/dev/null", []),
    # A newline in quotes stays in its command; a quote never closed ends what bash runs.
    ('echo "a\nb" >/dev/null; PATH=/opt/aa', ["/opt/aa"]),
    ('echo "unclosed\nPATH=/opt/ag', []),
    ("echo a\\ #b >/dev/null; PATH=/opt/ab", ["/opt/ab"]),      # an escaped space: `#` does not begin a word
    # $'...' decodes backslash escapes, an escaped quote among them.
    ("echo $'it\\'s' >/dev/null; PATH=/opt/ah", ["/opt/ah"]),
    ("PATH=$'/opt/a\\x6b':$'/opt/\\141l'", ["/opt/ak", "/opt/al"]),
    ("echo $'unclosed\nPATH=/opt/ao", []),
    # Only a space or tab ends a word: a carriage return stays in it.
    ("PATH=/opt/ap\r:/opt/aq", ["/opt/ap\r", "/opt/aq"]),
    ("export PATH=/opt/ar\r:/opt/as", ["/opt/ar\r", "/opt/as"]),
    ("true\rPATH=/opt/at", []),
])
def test_root_s_shell_files_set_path_as_bash_reads_them(line, folders):
    found = hd._shell_paths(lambda name: line + "\n" if name == "/root/.bashrc" else "")
    assert sorted(part for _where, value in found for part in value.split(":")) == folders


def test_a_carriage_return_in_root_s_shell_file_does_not_end_the_line(root, tmp_path):
    """bash ends a line at \\n alone, and keeps a \\r in its word: `PATH=/usr/bin\\r:/srv/bin` puts /srv/bin on root's
    path. Text mode turned the \\r into a \\n first, and the part after it was taken for a command."""
    (root / "srv/bin").mkdir(parents=True)
    (root / "root").mkdir()
    (root / "root/.bashrc").write_bytes(b"PATH=/usr/bin:/bin\r:/srv/bin\n")
    manifest = tmp_path / "hardening.json"
    hd.baseline(manifest, root=str(root), review=reviewer(GOOD), budget=30)
    os.chmod(root / "srv/bin", 0o777)
    assert rules(hd.check(manifest, review=reviewer(GOOD), budget=30)) == [
        ("CRITICAL", "PATH_FOLDER_WRITABLE", "file:/srv/bin")]


def test_a_symlinked_search_path_folder_is_checked_where_it_leads(root, tmp_path):
    (root / "opt/owner/bin").mkdir(parents=True)
    os.symlink("/opt/owner/bin", root / "usr/local/tools")
    (root / "etc/environment").write_text('PATH="/usr/local/tools:/usr/bin"\n')
    manifest = tmp_path / "hardening.json"
    hd.baseline(manifest, root=str(root), review=reviewer(GOOD), budget=30)
    os.chmod(root / "opt/owner", 0o777)          # whoever can write here can rename bin and put their own in place
    assert rules(hd.check(manifest, review=reviewer(GOOD), budget=30)) == [
        ("CRITICAL", "PATH_FOLDER_WRITABLE", "file:/opt/owner")]


def test_an_overlay_root_is_searched_and_network_mounts_are_a_gap(root, tmp_path):
    probe = root / "usr/bin/tool"
    if not _can_set_capabilities(probe):
        pytest.skip("setting file capabilities needs root and a file system that keeps them")
    (root / "proc/self").mkdir(parents=True)
    (root / "proc/self/mountinfo").write_text(
        "1 0 0:50 / / rw - overlay overlay rw,lowerdir=/a,upperdir=/b\n"
        "2 1 0:51 / /mnt/share rw - nfs4 server:/export rw\n")
    (root / "mnt/share").mkdir(parents=True)
    (root / "mnt/share/far").write_text("")
    os.setxattr(root / "mnt/share/far", "security.capability", cap_value(SETUID))
    caps, gaps = hd.file_capabilities(str(root), budget=30)
    assert sorted(caps) == ["/usr/bin/tool"], "the overlay root is searched, the network share is not"
    assert gaps == ["1 network or FUSE mount was not searched for file capabilities: /mnt/share"]


def test_the_kernel_s_own_views_are_never_a_gap(root):
    """A container's report said /proc and /sys were network or FUSE mounts left out: they are left out by design,
    and the kernel's other views (cgroups, debugfs) hold no files with capabilities either."""
    (root / "proc/self").mkdir(parents=True, exist_ok=True)
    (root / "proc/self/mountinfo").write_text(
        "1 0 0:50 / / rw - overlay overlay rw\n"
        "2 1 0:4 / /proc rw - proc proc rw\n"
        "3 1 0:5 / /sys rw - sysfs sysfs rw\n"
        "4 1 0:6 / /cgroups rw - cgroup2 cgroup2 rw\n"
        "5 1 0:7 / /mnt/far rw - fuse.sshfs host:/ rw\n"
        "6 1 0:8 / /mnt/auto rw - autofs systemd-1 rw\n")
    for folder in ("cgroups", "mnt/far", "mnt/auto"):
        (root / folder).mkdir(parents=True)
    _caps, gaps = hd.file_capabilities(str(root), budget=30)
    assert gaps == ["2 network or FUSE mounts were not searched for file capabilities: /mnt/auto, /mnt/far"]


def test_a_kernel_view_mounted_elsewhere_is_not_walked(root, monkeypatch):
    """Codex on #1091: a cgroup tree or a host's /proc mounted outside the fixed list was walked, spending the
    search's budget, so a capability on a file found later was missed."""
    (root / "proc/self").mkdir(parents=True, exist_ok=True)
    (root / "proc/self/mountinfo").write_text("1 0 0:50 / / rw - overlay overlay rw\n"
                                              "2 1 0:6 / /cgroups rw - cgroup2 cgroup2 rw\n")
    for index in range(50):
        (root / f"cgroups/slice{index}").mkdir(parents=True)
        (root / f"cgroups/slice{index}/cgroup.procs").write_text("")
    walked = []
    real_scandir = hd.os.scandir
    monkeypatch.setattr(hd.os, "scandir", lambda folder: walked.append(str(folder)) or real_scandir(folder))
    _caps, gaps = hd.file_capabilities(str(root), budget=30)
    assert not any("/cgroups" in folder for folder in walked), "pruned, not walked"
    assert gaps == []


def test_a_permitted_capability_switched_on_is_reported(root, tmp_path):
    probe = root / "usr/bin/tool"
    if not _can_set_capabilities(probe):
        pytest.skip("setting file capabilities needs root and a file system that keeps them")
    os.setxattr(probe, "security.capability", cap_value(NET_RAW, effective=False))
    manifest = tmp_path / "hardening.json"
    hd.baseline(manifest, root=str(root), review=reviewer(GOOD), budget=30)
    os.setxattr(probe, "security.capability", cap_value(NET_RAW, effective=True))
    report = hd.check(manifest, review=reviewer(GOOD), budget=30)
    assert rules(report) == [("MEDIUM", "FILE_CAPABILITY_CHANGED", "file:/usr/bin/tool")]
    assert report["findings"][0]["detail"] == "/usr/bin/tool holds cap_net_raw+ep"
