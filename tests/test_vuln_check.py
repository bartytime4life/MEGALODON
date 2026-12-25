"""Known-vulnerable software: pending security fixes joined to exposed services, kernels and code not yet restarted."""
from __future__ import annotations

import json
import os
import time

import pytest

from megalodon import vuln_check as vc
from test_process_network import proc, row, tables

APT = """NOTE: This is only a simulation!
Inst libssl3 [3.0.2-0ubuntu1.10] (3.0.2-0ubuntu1.12 Ubuntu:22.04/jammy-updates, Ubuntu:22.04/jammy-security [amd64])
Inst libgcc-s1:i386 [12.3.0-1] (12.3.0-2 Debian-Security:12/stable-security [i386])
Inst docker-ce [5:27.0.1-1] (5:27.1.0-1 Docker CE:jammy [amd64])
Conf libssl3 (3.0.2-0ubuntu1.12 Ubuntu:22.04/jammy-security [amd64])
"""
DNF = """FEDORA-2026-1a2b3c Important/Sec. openssl-libs-1:3.1.4-2.fc41.x86_64
FEDORA-2026-4d5e6f Moderate/Sec.  kernel-6.11.4-301.fc41.x86_64
"""

# dnf5 (`dnf` from Fedora 41 on): libdnf5-cli's advisory table, Name Type Severity Package Issued; Severity may be empty.
DNF5 = """Name                   Type     Severity                             Package              Issued
FEDORA-2026-1a2b3c     security Important    openssl-libs-1:3.1.4-2.fc41.x86_64 2026-11-02 03:14:07
FEDORA-2026-4d5e6f     security Moderate          kernel-6.11.4-301.fc41.x86_64 2026-11-03 10:00:00
FEDORA-2026-7a8b9c     security                    python3-idna-3.7-1.fc41.noarch 2026-11-04 08:30:00
"""


def runner(text):
    calls = []

    def run(argv):
        calls.append(argv)
        return text, ''
    run.calls = calls
    return run


def test_update_lists_are_read():
    found = vc.apt_updates(APT)
    assert sorted(found) == ["docker-ce", "libgcc-s1:i386", "libssl3"]
    assert found["libssl3"]["security"] and found["libgcc-s1:i386"]["security"] and not found["docker-ce"]["security"]
    assert (found["libssl3"]["arch"], found["libgcc-s1:i386"]["arch"]) == ("amd64", "i386")
    assert found["libssl3"]["available"] == "3.0.2-0ubuntu1.12"
    found = vc.dnf_updates(DNF)
    assert sorted(found) == ["kernel", "openssl-libs"] and found["openssl-libs"]["severity"] == "Important"


def test_dnf5_advisory_table_is_read(tmp_path):
    """dnf5 prints a table, not dnf 4's Severity/Sec. label: every security advisory in it is a waiting fix."""
    found = vc.dnf_updates(DNF5)
    assert sorted(found) == ["kernel", "openssl-libs", "python3-idna"]
    assert found["openssl-libs"] == dict(available="openssl-libs-1:3.1.4-2.fc41.x86_64", security=True,
                                         advisory="FEDORA-2026-1a2b3c", severity="Important")
    assert (found["kernel"]["severity"], found["python3-idna"]["severity"]) == ("Moderate", "Unknown")
    assert found["python3-idna"]["available"] == "python3-idna-3.7-1.fc41.noarch"
    (tmp_path / "proc").mkdir()
    report = vc.check(str(tmp_path), run=runner(DNF5), release="6.11.4-301.fc41.x86_64")
    assert report["manager"] == "dnf" and rules(report) == [("HIGH", "SECURITY_UPDATES_PENDING", "packages:dnf")]
    # dnf5 keeps its metadata in /var/cache/libdnf5: how old it is is read there, and only there when `dnf` is dnf5.
    (tmp_path / "usr/bin").mkdir(parents=True)
    os.symlink("dnf5", tmp_path / "usr/bin/dnf")
    for cache, days in (("libdnf5", 10), ("dnf", 1)):        # dnf 4's cache, left from before the upgrade
        repomd = tmp_path / f"var/cache/{cache}/updates-0123456789abcdef/repodata/repomd.xml"
        repomd.parent.mkdir(parents=True)
        repomd.write_text("")
        old = time.time() - days * 86400
        os.utime(repomd, (old, old))
    report = vc.check(str(tmp_path), run=runner(DNF5), release="6.11.4-301.fc41.x86_64")
    assert report["lists_age_days"] == 10.0 and ("MEDIUM", "PACKAGE_LISTS_STALE", "packages:dnf") in rules(report)
    # dnf 4 (/usr/bin/dnf -> dnf-3) reads its own cache, whatever dnf5's says.
    os.unlink(tmp_path / "usr/bin/dnf")
    os.symlink("dnf-3", tmp_path / "usr/bin/dnf")
    assert vc.check(str(tmp_path), run=runner(DNF5), release="6.11.4-301.fc41.x86_64")["lists_age_days"] == 1.0


@pytest.mark.parametrize("manager", ["apt", "dnf"])
def test_missing_package_lists_are_a_gap_and_keep_earlier_warnings_open(tmp_path, manager):
    """With no lists the package manager prints nothing, exactly as it does when nothing waits."""
    from megalodon import results
    root = tmp_path / "root"
    (root / "proc").mkdir(parents=True)
    text, lists = (DNF, root / "var/cache/dnf/updates/repodata/repomd.xml") if manager == "dnf" else \
        (APT, root / "var/lib/apt/lists/archive_dists_jammy_InRelease")
    if manager == "apt":
        (root / "var/lib/dpkg").mkdir(parents=True)
        (root / "var/lib/dpkg/status").write_text("")
    lists.parent.mkdir(parents=True)
    lists.write_text("")

    def run(text):
        report = vc.check(str(root), run=runner(text), release="6.11.4")
        results.keep("vulns", report, 1 if report["findings"] else 0, folder=tmp_path / "kept")
        return report, json.loads((tmp_path / "kept/vulns.json").read_text())
    assert run(text)[0]["gaps"] == []
    lists.unlink()
    report, record = run("")
    assert report["lists_age_days"] is None and report["findings"] == []
    assert len(report["gaps"]) == 1 and "cannot be told" in report["gaps"][0]
    assert [e["finding"]["rule_id"] for e in record["carried"]["findings"]] == ["SECURITY_UPDATES_PENDING"]
    lists.write_text("")
    report, record = run("")
    assert report["gaps"] == [] and "carried" not in record, "fresh lists that offer nothing do close it"


def maps(root, pid, *paths):
    (root / f"proc/{pid}/maps").write_text("".join(
        f"7f00{i:04x}000-7f00{i:04x}fff r-xp 00000000 08:01 {100 + i} {p}\n" for i, p in enumerate(paths)))


@pytest.fixture
def host(tmp_path):
    root = tmp_path / "root"
    (root / "var/lib/dpkg/info").mkdir(parents=True)
    (root / "var/lib/dpkg/status").write_text("")
    # dpkg lists /lib/...; a merged-/usr system runs it from /usr/lib/...
    (root / "var/lib/dpkg/info/libssl3:amd64.list").write_text("/lib/x86_64-linux-gnu/libssl.so.3\n")
    (root / "var/lib/dpkg/info/nginx-core.list").write_text("/usr/sbin/nginx\n")
    (root / "var/lib/dpkg/info/cron.list").write_text("/usr/sbin/cron\n")
    (root / "var/lib/apt/lists").mkdir(parents=True)
    (root / "var/lib/apt/lists/archive_dists_jammy_InRelease").write_text("")
    tables(root, tcp=[row(("0.0.0.0", 443), ("0.0.0.0", 0), "0A", 801),
                      row(("127.0.0.1", 8080), ("0.0.0.0", 0), "0A", 802)])
    proc(root, 300, "/usr/sbin/nginx", [801])                           # reachable from anywhere
    maps(root, 300, "/usr/sbin/nginx", "/usr/lib/x86_64-linux-gnu/libssl.so.3")
    proc(root, 301, "/usr/local/bin/admin", [802])                      # loopback only
    maps(root, 301, "/usr/lib/x86_64-linux-gnu/libssl.so.3")
    proc(root, 302, "/usr/sbin/cron", [])                               # updated, not restarted
    maps(root, 302, "/usr/sbin/cron", "/usr/lib/x86_64-linux-gnu/libpam.so.0 (deleted)")
    (root / "boot").mkdir()
    for version in ("6.1.0-9-amd64", "6.1.0-10-amd64"):
        (root / f"boot/vmlinuz-{version}").write_text("")
    return root


def rules(report):
    return [(f["severity"], f["rule_id"], f["subject"]) for f in report["findings"]]


def test_an_exposed_service_with_a_waiting_fix_comes_first(host):
    run = runner(APT)
    report = vc.check(str(host), run=run, release="6.1.0-9-amd64")
    assert run.calls == [["apt-get", "-s", "-o", "Debug::NoLocking=true", "-o", "APT::Get::Show-Versions=true",
                          "dist-upgrade"]], "a simulation: nothing installed, no lock taken"
    assert rules(report) == [
        ("CRITICAL", "VULNERABLE_EXPOSED_SERVICE", "process:300"),
        ("HIGH", "KERNEL_FIX_NOT_RUNNING", "kernel"),
        ("HIGH", "SECURITY_UPDATES_PENDING", "packages:apt"),
        ("MEDIUM", "FIX_NOT_RUNNING", "process:302")]
    exposed = report["findings"][0]
    assert exposed["listening"] == ["0.0.0.0:443"] and exposed["packages"] == ["libssl3"]
    assert "running 6.1.0-9-amd64, installed 6.1.0-10-amd64" in report["findings"][1]["detail"]
    assert report["security_updates"] == 2 and report["updates"] == 3
    assert "libpam.so.0" in report["findings"][3]["detail"]


def test_a_restart_due_on_an_exposed_service_stale_lists_and_a_requested_reboot(host):
    maps(host, 300, "/usr/sbin/nginx", "/usr/lib/x86_64-linux-gnu/libz.so.1 (deleted)")
    old = time.time() - 10 * 86400
    os.utime(host / "var/lib/apt/lists/archive_dists_jammy_InRelease", (old, old))
    (host / "run").mkdir()
    (host / "run/reboot-required").write_text("*** System restart required ***\n")
    (host / "run/reboot-required.pkgs").write_text("linux-image-6.1.0-10-amd64\nlibc6\n")
    report = vc.check(str(host), run=runner(""), release="6.1.0-10-amd64")
    assert rules(report) == [
        ("HIGH", "KERNEL_FIX_NOT_RUNNING", "kernel"), ("HIGH", "FIX_NOT_RUNNING_EXPOSED", "process:300"),
        ("MEDIUM", "PACKAGE_LISTS_STALE", "packages:apt"), ("MEDIUM", "FIX_NOT_RUNNING", "process:302")]
    assert "a reboot was asked for by libc6, linux-image-6.1.0-10-amd64" in report["findings"][0]["detail"]
    assert "listens on 0.0.0.0:443" in report["findings"][1]["detail"]


def test_dnf_hosts_and_a_clean_machine(tmp_path, host):
    root = tmp_path / "fedora"
    (root / "proc").mkdir(parents=True)
    report = vc.check(str(root), run=runner(DNF), release="6.11.4-301.fc41.x86_64")
    assert report["manager"] == "dnf" and rules(report) == [("HIGH", "SECURITY_UPDATES_PENDING", "packages:dnf")]
    clean = vc.check(str(host), run=runner(""), release="6.1.0-10-amd64")
    assert rules(clean) == [("MEDIUM", "FIX_NOT_RUNNING", "process:302")], "only the program not yet restarted"


@pytest.mark.parametrize(("running", "installed"), [
    ("6.6.31+rpt-rpi-v8", ("6.6.31+rpt-rpi-v8", "6.6.31+rpt-rpi-2712")),   # Raspberry Pi OS, 64-bit, on a Pi 4
    ("6.6.31+rpt-rpi-v6", ("6.6.31+rpt-rpi-v6", "6.6.31+rpt-rpi-v7", "6.6.31+rpt-rpi-v7l")),   # 32-bit, Pi Zero
    ("6.8.0-45-generic", ("6.8.0-45-generic", "6.8.0-45-generic-64k")),
])
def test_another_flavour_of_the_running_kernel_is_not_a_newer_kernel(tmp_path, running, installed):
    root = tmp_path / "pi"
    (root / "proc").mkdir(parents=True)
    (root / "boot").mkdir()
    for version in installed:
        (root / f"boot/vmlinuz-{version}").write_text("")
    report = vc.check(str(root), run=runner(""), release=running)
    assert rules(report) == [] and report["kernel"]["newest_installed"] == running
    (root / f"boot/vmlinuz-{installed[-1].replace('6.31', '6.51').replace('0-45', '0-47')}").write_text("")
    newer = vc.check(str(root), run=runner(""), release=running)
    assert rules(newer) == [("HIGH", "KERNEL_FIX_NOT_RUNNING", "kernel")], "a newer version of any flavour still is"


@pytest.mark.parametrize(("running", "flavour", "newer"), [
    ("6.1.0-0.deb11.48-amd64", "6.1.0-0.deb11.48-rt-amd64", "6.1.0-0.deb11.49-amd64"),   # Debian 11, 6.1 kernels
    ("5.10.0-0.bpo.15-amd64", "5.10.0-0.bpo.15-cloud-amd64", "5.10.0-0.bpo.16-amd64"),   # older backports
])
def test_a_debian_abi_revision_after_a_release_name_is_part_of_the_version(tmp_path, running, flavour, newer):
    root = tmp_path / "bullseye"
    (root / "proc").mkdir(parents=True)
    (root / "boot").mkdir()
    for version in (running, flavour):
        (root / f"boot/vmlinuz-{version}").write_text("")
    assert rules(vc.check(str(root), run=runner(""), release=running)) == [], "another flavour is not newer"
    (root / f"boot/vmlinuz-{newer}").write_text("")
    report = vc.check(str(root), run=runner(""), release=running)
    assert rules(report) == [("HIGH", "KERNEL_FIX_NOT_RUNNING", "kernel")]
    assert report["kernel"]["newest_installed"] == newer


def test_the_cli(host, capsys, monkeypatch):
    from megalodon.cli import main
    real = vc.check
    monkeypatch.setattr(vc, "check", lambda **kw: real(str(host), run=runner(APT), release="6.1.0-10-amd64", **kw))
    with pytest.raises(SystemExit) as exit_:
        main(["vulns", "check"])
    assert exit_.value.code == 1
    assert json.loads(capsys.readouterr().out)["findings"][0]["rule_id"] == "VULNERABLE_EXPOSED_SERVICE"


def test_another_architectures_fix_and_replaced_data_files_are_not_reported(host):
    # Only the i386 copy of libssl3 has a fix waiting; nginx loads the amd64 one.
    (host / "var/lib/dpkg/info/libssl3:i386.list").write_text("/lib/i386-linux-gnu/libssl.so.3\n")
    foreign = ("Inst libssl3:i386 [3.0.2-0ubuntu1.10] (3.0.2-0ubuntu1.12 Ubuntu:22.04/jammy-security [i386])\n")
    # A replaced locale archive is data, mapped read-only; it needs no restart.
    (host / "proc/300/maps").write_text(
        "7f0000000000-7f0000000fff r-xp 00000000 08:01 100 /usr/sbin/nginx\n"
        "7f0000001000-7f0000001fff r-xp 00000000 08:01 101 /usr/lib/x86_64-linux-gnu/libssl.so.3\n"
        "7f0000002000-7f0000002fff r--p 00000000 08:01 102 /usr/lib/locale/locale-archive (deleted)\n")
    report = vc.check(str(host), run=runner(foreign), release="6.1.0-10-amd64")
    assert rules(report) == [("HIGH", "SECURITY_UPDATES_PENDING", "packages:apt"),
                             ("MEDIUM", "FIX_NOT_RUNNING", "process:302")]
    assert report["findings"][0]["packages"] == ["libssl3:i386"]
    # The same service loading the i386 library is reported.
    (host / "proc/300/maps").write_text("7f0000000000-7f0000000fff r-xp 00000000 08:01 100 "
                                        "/usr/lib/i386-linux-gnu/libssl.so.3\n")
    exposed = vc.check(str(host), run=runner(foreign), release="6.1.0-10-amd64")["findings"][0]
    assert (exposed["rule_id"], exposed["packages"]) == ("VULNERABLE_EXPOSED_SERVICE", ["libssl3:i386"])


def test_the_processes_of_one_program_needing_a_restart_are_one_finding(host):
    """A browser runs as dozens of processes: one finding names them all, so the list stays readable."""
    asound = "/usr/lib/x86_64-linux-gnu/libasound.so.2 (deleted)"
    for pid in range(400, 412):                                     # twelve processes of one browser
        proc(host, pid, "/opt/browser/browser", [])
        maps(host, pid, "/opt/browser/browser", asound)
    # Its other processes map other libraries: one restart still fixes them all, so they are not listed apart.
    proc(host, 420, "/opt/browser/browser", [])
    maps(host, 420, "/opt/browser/browser", "/usr/lib/x86_64-linux-gnu/libcrypto.so.3 (deleted)")
    report = vc.check(str(host), run=runner(""), release="6.1.0-10-amd64")
    assert rules(report) == [("MEDIUM", "FIX_NOT_RUNNING", "process:302"),
                             ("MEDIUM", "FIX_NOT_RUNNING", "program:/opt/browser/browser")]
    grouped = report["findings"][1]
    assert grouped["processes"] == 13 and grouped["files"] == ["/usr/lib/x86_64-linux-gnu/libasound.so.2",
                                                               "/usr/lib/x86_64-linux-gnu/libcrypto.so.3"]
    assert [p["pid"] for p in grouped["evidence"]["processes"]] == list(range(400, 412)) + [420]
    assert grouped["detail"] == ("/opt/browser/browser (13 processes: pids 400, 401, 402, 403, 404, 405, 406, 407 "
                                 "and 5 more) still runs replaced code: /usr/lib/x86_64-linux-gnu/libasound.so.2, "
                                 "/usr/lib/x86_64-linux-gnu/libcrypto.so.3; restart it")
    single = report["findings"][0]
    assert "processes" not in single and single["detail"].startswith("/usr/sbin/")


def test_an_exposed_process_is_never_merged_with_its_programs_others(host, monkeypatch):
    monkeypatch.setattr(vc, "MAX_LISTED", 2)
    maps(host, 300, "/usr/sbin/nginx", "/usr/lib/x86_64-linux-gnu/libz.so.1 (deleted)")    # listens on 0.0.0.0:443
    for pid in (310, 311, 312):                                                           # its workers do not
        proc(host, pid, "/usr/sbin/nginx", [])
        maps(host, pid, "/usr/sbin/nginx", "/usr/lib/x86_64-linux-gnu/libz.so.1 (deleted)")
    report = vc.check(str(host), run=runner(""), release="6.1.0-10-amd64")
    found = {(f["rule_id"], f["subject"]) for f in report["findings"]}
    assert ("FIX_NOT_RUNNING_EXPOSED", "process:300") in found
    assert ("FIX_NOT_RUNNING", "program:/usr/sbin/nginx") in found
    workers = next(f for f in report["findings"] if f["subject"] == "program:/usr/sbin/nginx")
    assert workers["processes"] == 3 and len(workers["evidence"]["processes"]) == 2, "evidence is bounded"


def test_one_unreadable_process_is_said_as_one(host, monkeypatch):
    (host / "proc/303").mkdir()                                          # another account's: no map to read
    monkeypatch.setattr(vc.os, "geteuid", lambda: 1000)
    assert vc.check(str(host), run=runner(""), release="6.1.0-10-amd64")["gaps"] == [
        "1 process could not be read; run as root to see every service"]
    (host / "proc/304").mkdir()
    assert vc.check(str(host), run=runner(""), release="6.1.0-10-amd64")["gaps"] == [
        "2 processes could not be read; run as root to see every service"]


def test_a_service_on_ipv4_mapped_loopback_is_not_exposed(host):
    """Java binds 127.0.0.1 through an IPv6 socket: the kernel lists it in tcp6 as ::ffff:127.0.0.1, which some
    Python releases (Ubuntu 24.04's 3.12.3, for one) do not call loopback."""
    tables(host, tcp=[row(("127.0.0.1", 8080), ("0.0.0.0", 0), "0A", 802)],
           tcp6=[row(("::ffff:127.0.0.1", 8443), ("::", 0), "0A", 803),
                 row(("::ffff:192.0.2.7", 9443), ("::", 0), "0A", 804)])
    (host / "proc/300").rename(host / "proc/old-300")                  # nginx is not running
    proc(host, 303, "/usr/lib/jvm/java-17/bin/java", [803])            # loopback only
    maps(host, 303, "/usr/lib/jvm/java-17/bin/java", "/usr/lib/x86_64-linux-gnu/libssl.so.3")
    report = vc.check(str(host), run=runner(APT), release="6.1.0-10-amd64")
    assert "VULNERABLE_EXPOSED_SERVICE" not in {f["rule_id"] for f in report["findings"]}
    # The same program on an IPv4-mapped address of the network is still exposed.
    proc(host, 304, "/usr/lib/jvm/java-17/bin/java", [804])
    maps(host, 304, "/usr/lib/jvm/java-17/bin/java", "/usr/lib/x86_64-linux-gnu/libssl.so.3")
    exposed = vc.check(str(host), run=runner(APT), release="6.1.0-10-amd64")["findings"][0]
    assert (exposed["rule_id"], exposed["subject"]) == ("VULNERABLE_EXPOSED_SERVICE", "process:304")
