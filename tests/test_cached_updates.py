"""Waiting updates on zypper, pacman and apk systems, from what is cached and never from the network.

The answers are zypper 1.14.94's, pacman 7.1's and apk-tools 3.0.12's, from containers with a made-up source."""
from __future__ import annotations

import os
import time

import pytest

from megalodon import cached_updates as cu
from megalodon import vuln_check as vc
from tests.test_vuln_check import maps, proc, row, tables

HEAD = "<?xml version='1.0'?>\n<stream>\n<message type=\"info\">Loading repository data...</message>\n"
PATCH = ('<update kind="patch" name="TEST-2026-1" edition="1" arch="noarch" status="needed" category="{}" '
         'severity="important" pkgmanager="false" restart="false" interactive="false"><summary>Security update for '
         'openssl-3</summary><description>d</description><license/><source url="http://x/" alias="up"/></update>')
PACKAGE = ('<update kind="package" name="{}" edition="9.0-1" arch="x86_64" edition-old="3.1-1"><summary>s</summary>'
           '</update>')
INFO = """Repository  : up
Name        : TEST-2026-1
Version     : 1
Status      : needed
Summary     : Security update for openssl-3
Description :
    Name : not-a-patch
Provides    : patch:TEST-2026-1 = 1
Conflicts   : [2]
    libopenssl3.x86_64 &lt; 9.0-1
    openssl-3.x86_64 &lt; 9.0-1
"""


def answer(*updates):
    return (HEAD + '<update-status version="0.6">\n<update-list>\n' + "".join(updates)
            + "</update-list>\n</update-status>\n</stream>\n")


def aged(path, days=0, text=""):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    when = time.time() - days * 86400
    os.utime(path, (when, when))
    return path


class Machine:
    def __init__(self, root):
        self.root, self.asked, self.answers = root, [], {}
        (root / "proc").mkdir(parents=True)

    def run(self, argv):
        self.asked.append(argv)
        for word, text in self.answers.items():
            if word in argv:
                return text if isinstance(text, tuple) else (text, "")
        return "", ""

    def check(self):
        return vc.check(str(self.root), run=self.run, release="6.1.0", home=str(self.root / "home"))


@pytest.fixture
def suse(tmp_path):
    machine = Machine(tmp_path / "root")
    aged(machine.root / "etc/zypp/repos.d/up.repo", 0, "[up]\nenabled=1\nbaseurl=http://x/\n")
    aged(machine.root / "etc/zypp/repos.d/off.repo", 0, "[off]\nenabled=0\nbaseurl=http://x/\n")
    aged(machine.root / "var/cache/zypp/raw/up/repodata/repomd.xml", 2, '<data type="updateinfo">')
    aged(machine.root / "usr/lib/sysimage/rpm/Packages.db")
    line = "\t0:3.1-1\tx86_64\t8\t" + "0" * 64 + "\t33188\t0\t4294967295\t0\t\t"
    machine.answers = {"list-patches": answer(PATCH.format("security")), "info":
                       HEAD + f'<message type="info">{INFO}</message></stream>',
                       "-qa": f"libopenssl3{line}/usr/lib64/libssl.so.3\nnginx{line}/usr/sbin/nginx\n"}
    return machine


def test_a_security_patch_is_named_by_the_installed_package_it_fixes(suse):
    report = suse.check()
    assert (report["manager"], report["security_updates"], report["lists_age_days"]) == ("zypper", 1, 2.0)
    assert [(f["rule_id"], f["packages"]) for f in report["findings"]] == \
        [("SECURITY_UPDATES_PENDING", ["libopenssl3"])], "openssl-3 is not installed here"
    assert report["gaps"] == []


def test_a_reachable_service_is_tied_to_the_waiting_patch(suse):
    tables(suse.root, tcp=[row(("0.0.0.0", 443), ("0.0.0.0", 0), "0A", 801)])
    proc(suse.root, 300, "/usr/sbin/nginx", [801])
    maps(suse.root, 300, "/usr/sbin/nginx", "/usr/lib64/libssl.so.3")
    assert ("CRITICAL", "VULNERABLE_EXPOSED_SERVICE") in \
        [(f["severity"], f["rule_id"]) for f in suse.check()["findings"]]


def test_a_recommended_patch_is_no_security_update(suse):
    suse.answers["list-patches"] = answer(PATCH.format("recommended"))
    report = suse.check()
    assert (report["updates"], report["security_updates"], report["findings"], report["gaps"]) == (1, 0, [], [])


def test_zypper_is_only_asked_about_sources_with_a_cached_list(suse):
    """Asked about any other, it downloads a list even with --no-refresh."""
    aged(suse.root / "etc/zypp/repos.d/new.repo", 0, "[new]\nenabled=1\nbaseurl=http://y/\n")
    report = suse.check()
    zypper = [argv for argv in suse.asked if argv[0] == "zypper"]
    assert zypper and all("--no-refresh" in argv and argv[argv.index("-r") + 1] == "up" and argv.count("-r") == 1
                          for argv in zypper)
    assert len(report["gaps"]) == 1 and "no cached list for new" in report["gaps"][0]
    (suse.root / "var/cache/zypp/raw/up/repodata/repomd.xml").unlink()
    suse.asked.clear()
    report = suse.check()
    assert not [argv for argv in suse.asked if argv[0] == "zypper"]
    assert report["security_updates"] is None and "cannot be told" in report["gaps"][0]


def test_a_source_that_publishes_no_patches_cannot_tell(suse):
    """As openSUSE Tumbleweed's."""
    aged(suse.root / "var/cache/zypp/raw/up/repodata/repomd.xml", 0, '<data type="primary">')
    suse.answers.update({"list-patches": answer(), "list-updates": answer(PACKAGE.format("bash"))})
    report = suse.check()
    assert report["findings"] == [] and report["updates"] == 1 and report["security_updates"] is None
    assert "cannot tell" in report["gaps"][0] and "bash" in report["gaps"][0]


@pytest.mark.parametrize("text", [(None, "no zypper"), "", "<stream>", "<!DOCTYPE x><stream><update-status/></stream>",
                                  HEAD + '<message type="error">locked</message></stream>'])
def test_an_answer_that_is_none_is_a_gap(suse, text):
    suse.answers["list-patches"] = text
    report = suse.check()
    assert report["security_updates"] is None and any("cannot be told" in gap for gap in report["gaps"])


# ------------------------------------------------------------------ pacman and apk

@pytest.fixture
def arch(tmp_path):
    machine = Machine(tmp_path / "root")
    aged(machine.root / "etc/pacman.conf", 0, "[options]\nHoldPkg = x\n[core]\nServer = x\n[extra]\nServer = x\n")
    (machine.root / "var/lib/pacman/local").mkdir(parents=True)
    aged(machine.root / "var/lib/pacman/sync/core.db", 1)
    aged(machine.root / "var/lib/pacman/sync/extra.db", 3)
    machine.answers = {"-Qu": "acl 2.4.0-1 -> 9.9-1 [ignored]\nbash 5.3.20-1 -> 9.9-1\n"}
    return machine


@pytest.fixture
def alpine(tmp_path):
    machine = Machine(tmp_path / "root")
    aged(machine.root / "lib/apk/db/installed")
    aged(machine.root / "var/cache/apk/APKINDEX.45172fda.tar.gz", 1)
    machine.answers = {"version": "Installed:                                Available:\n"
                                  "musl-1.2.6-r7                           < 9.9.9-r0 \n"
                                  "py3-a-b-2.0_git20260101-r0              < 2.1-r0 \n"}
    return machine


@pytest.mark.parametrize("name, packages", [("arch", "acl, bash"), ("alpine", "musl, py3-a-b")])
def test_waiting_updates_that_say_nothing_of_security_cannot_tell(request, name, packages):
    machine = request.getfixturevalue(name)
    report = machine.check()
    assert report["updates"] == 2 and report["security_updates"] is None and report["findings"] == []
    assert len(report["gaps"]) == 1 and packages in report["gaps"][0] and "cannot tell" in report["gaps"][0]


@pytest.mark.parametrize("name, word", [("arch", "-Qu"), ("alpine", "version")])
def test_nothing_waiting_on_fresh_lists_is_clean(request, name, word):
    machine = request.getfixturevalue(name)
    machine.answers[word] = ""
    report = machine.check()
    assert (report["updates"], report["security_updates"], report["gaps"]) == (0, 0, [])


@pytest.mark.parametrize("name, lists", [("arch", "var/lib/pacman/sync"), ("alpine", "var/cache/apk")])
def test_no_lists_and_old_lists(request, name, lists):
    machine = request.getfixturevalue(name)
    for path in (machine.root / lists).iterdir():
        aged(path, 9)
    assert "PACKAGE_LISTS_STALE" in [f["rule_id"] for f in machine.check()["findings"]]
    for path in list((machine.root / lists).iterdir()):
        path.unlink()
    machine.asked.clear()
    report = machine.check()
    assert "cannot be told" in report["gaps"][0] and report["security_updates"] is None
    assert not [argv for argv in machine.asked if argv[0] in ("apk", "pacman")]


def test_apk_is_kept_off_the_network(alpine):
    """apk 3 downloads new lists on almost any command."""
    alpine.check()
    asked = [argv for argv in alpine.asked if argv[0] == "apk"]
    assert asked and all(argv[1] == "--no-network" for argv in asked)


def test_a_pacman_source_without_a_list_is_a_gap(arch):
    (arch.root / "var/lib/pacman/sync/extra.db").unlink()
    assert "no list for extra" in arch.check()["gaps"][0]


def test_an_apk_source_without_a_list_is_a_gap(alpine):
    alpine.answers["version"] = (alpine.answers["version"], "WARNING: opening from cache "
                                 "https://me:PLANTED@pkg.test/main/x86_64/APKINDEX.tar.gz: No such file or directory\n")
    gap = alpine.check()["gaps"][0]
    assert "no cached list for https://pkg.test/main" in gap and "PLANTED" not in gap


# ------------------------------------------------------------------ dnf and the kernel

def test_dnf_passes_over_a_source_it_has_no_list_for(tmp_path):
    root = tmp_path / "root"
    aged(root / "etc/yum.repos.d/a.repo", 0, "[updates]\nenabled=1\n[extra]\nname=x\n[off]\nenabled=0\n")
    aged(root / "var/cache/dnf/updates-0123456789abcdef/repodata/repomd.xml")
    (root / "proc").mkdir()
    gaps = vc.check(str(root), run=lambda argv: ("", ""), release="6.1.0")["gaps"]
    assert len(gaps) == 1 and "no cached list for extra," in gaps[0]


@pytest.mark.parametrize("folder, newer", [("usr/lib/modules", "6.18.2-arch1-1"), ("lib/modules", "6.18.2-0-lts")])
def test_a_kernel_whose_file_has_no_version(tmp_path, folder, newer):
    aged(tmp_path / "boot/vmlinuz-linux")
    aged(tmp_path / folder / newer / "modules.dep")
    assert vc.kernel(str(tmp_path), "6.18.1-arch1-1")[1] == newer
    (tmp_path / "boot/vmlinuz-6.18.9-1-default").write_text("")
    assert vc.kernel(str(tmp_path), "6.18.1")[1] == "6.18.9-1-default", "a version in /boot is what counts"


def test_which_manager(tmp_path):
    assert cu.manager(tmp_path) is None
