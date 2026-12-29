"""Proof of fix: each waiting fix ends fixed, still present or cannot tell, and seeing nothing is never proof.

Every machine here is synthetic: a dpkg list, package file lists and a /proc tree in a temporary folder.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import os

import pytest

from megalodon import fix_proof, host_checks_view, results, security_report
from megalodon import vuln_check as vc
from test_process_network import proc, row, tables

OLD, NEW, NEWER = "3.0.2-0ubuntu1.10", "3.0.2-0ubuntu1.12", "3.0.2-0ubuntu1.15"
LIB = "/usr/lib/x86_64-linux-gnu/libssl.so.3"
DAY = 86400
BOOT = 1_700_000_000
HZ = os.sysconf("SC_CLK_TCK")


class Host:
    """A machine whose packages, processes and clock a test moves."""

    def __init__(self, root):
        self.root, self.kept, self.now = root, [], datetime(2026, 12, 25, 6, 41, tzinfo=timezone.utc)
        self.packages = {"libssl3": ("amd64", "openssl", OLD), "nginx-core": ("amd64", "nginx", "1.18.0-6")}
        self.files = {"libssl3": ["/lib/x86_64-linux-gnu/libssl.so.3"], "nginx-core": ["/usr/sbin/nginx"]}
        self.waiting, self.kernel, self.installed = {"libssl3": (OLD, NEW)}, "6.1.0-9-amd64", {}
        for folder in ("var/lib/dpkg/info", "var/lib/apt/lists", "boot", "run"):
            (root / folder).mkdir(parents=True)
        (root / "var/lib/apt/lists/archive_dists_jammy_InRelease").write_text("")
        (root / "boot/vmlinuz-6.1.0-9-amd64").write_text("")
        tables(root, tcp=[row(("0.0.0.0", 443), ("0.0.0.0", 0), "0A", 801)])
        self.boot(BOOT)
        self.start(1, "/usr/lib/systemd/systemd", 1)
        self.start(300, "/usr/sbin/nginx", 100, "/usr/sbin/nginx", LIB, inodes=[801])

    def boot(self, at):
        self.booted = at
        (self.root / "proc/stat").write_text(f"cpu 1 2 3\nbtime {at}\n")

    def start(self, pid, program, after, *maps, inodes=(), flags=0):
        """A process started `after` seconds from boot."""
        proc(self.root, pid, program, list(inodes))
        self.stat(pid, after, flags)
        self.maps(pid, *(maps or (program,)))

    def stat(self, pid, after, flags=0):
        fields = ["S", "1", "1", "1", "0", "-1", str(flags)] + ["0"] * 12 + [str(after * HZ)]
        (self.root / f"proc/{pid}/stat").write_text(f"{pid} (a) b) {' '.join(fields)} 0 0\n")

    def maps(self, pid, *paths):
        (self.root / f"proc/{pid}/maps").write_text("".join(
            f"7f00{i:04x}000-7f00{i:04x}fff r-xp 00000000 08:01 {100 + i} {p}\n" for i, p in enumerate(paths)))

    def install(self, package, version, at=1000):
        """An update unpacked `at` seconds from boot."""
        arch, source, _ = self.packages[package]
        self.packages[package] = (arch, source, version)
        self.installed[package] = self.booted + at
        self.waiting.pop(package, None)

    def check(self, **more):
        info = self.root / "var/lib/dpkg/info"
        for package, paths in self.files.items():
            (info / f"{package}.list").write_text("\n".join(paths) + "\n")
            at = self.installed.get(package, BOOT - DAY)
            os.utime(info / f"{package}.list", (at, at))
        (self.root / "var/lib/dpkg/status").write_text("\n\n".join(
            f"Package: {name}\nStatus: install ok installed\nArchitecture: {arch}\nSource: {source}\nVersion: {version}"
            for name, (arch, source, version) in self.packages.items()) + "\n")
        text = "".join(f"Inst {name} [{was}] ({fixed} Ubuntu:22.04/jammy-security [amd64])\n"
                       for name, (was, fixed) in self.waiting.items())
        self.now += timedelta(days=1)
        report = vc.check(str(self.root), run=lambda argv: (text, ""), release=self.kernel, followed=self.kept, **more)
        # Kept and read back each time, as the command does.
        path = self.root.parent / "kept/fix-proof.json"
        fix_proof.save(report["fixes"][0], path)
        self.kept = fix_proof.load(path)
        return report

    def outcome(self, key="openssl"):
        found = [e for e in self.kept if e["key"] == key]
        return (found[0]["outcome"], found[0]["stage"]) if len(found) == 1 else found


@pytest.fixture
def host(tmp_path, monkeypatch):
    host = Host(tmp_path / "root")
    monkeypatch.setattr(vc, "_now", lambda: host.now)
    monkeypatch.setattr(os, "geteuid", os.geteuid)
    return host


def test_a_fix_installed_but_not_restarted_is_still_present_until_the_restart(host):
    host.check()
    assert host.outcome() == ("still_present", "not_installed")
    host.install("libssl3", NEW)
    host.maps(300, "/usr/sbin/nginx", LIB + " (deleted)")
    host.check()
    [entry] = host.kept
    assert host.outcome() == ("still_present", "not_restarted")
    assert "/usr/sbin/nginx (pid 300) still runs the old code" in entry["reason"]
    assert entry["after"]["old_code"] == [dict(pid=300, program="/usr/sbin/nginx")]
    # Restarted: a new process maps the new file.
    host.maps(300, "/usr/sbin/nginx", LIB)
    host.stat(300, 2000)
    host.check()
    [entry] = host.kept
    assert host.outcome() == ("fixed", None) and entry["closed"]
    assert entry["before"]["versions"] == [f"libssl3 {OLD}"] and entry["after"]["versions"] == [f"libssl3 {NEW}"]
    assert entry["before"]["at"] < entry["after"]["at"] and entry["before"]["exposed"] is True
    assert entry["after"]["programs"] == ["/usr/sbin/nginx"] and entry["targets"][0]["was"] == OLD


def test_an_offer_that_disappears_is_not_a_fix(host):
    """The control for the test above: nothing was installed, and the list just stopped naming it."""
    host.check()
    host.waiting = {}
    report = host.check()
    assert report["findings"] == [], "the check itself has nothing left to say"
    assert host.outcome() == ("still_present", "not_installed")
    assert f"{OLD} is installed and {NEW} has the fix" in host.kept[0]["reason"]


def test_a_library_renamed_by_the_update_is_still_the_old_code(host):
    old = "/usr/lib/x86_64-linux-gnu/libssl.so.3.0.2"
    host.files["libssl3"] = [old]
    host.maps(300, "/usr/sbin/nginx", old)
    host.check()
    host.install("libssl3", NEW)
    host.files["libssl3"] = [LIB]                               # no package lists the old name now
    host.maps(300, "/usr/sbin/nginx", old + " (deleted)")
    host.check()
    assert host.outcome() == ("still_present", "not_restarted")
    # One no check saw running before cannot be placed: that is not proof either way.
    host.maps(300, "/usr/sbin/nginx", "/usr/lib/x86_64-linux-gnu/libother.so.9 (deleted)")
    host.check()
    assert host.outcome() == ("cannot_tell", None) and "no installed package lists" in host.kept[0]["reason"]


@pytest.mark.parametrize("after, outcome", [(100, "cannot_tell"), (2000, "fixed")])
def test_a_program_that_cannot_be_read_blocks_the_proof_only_when_it_predates_the_fix(host, after, outcome):
    host.check()
    host.install("libssl3", NEW)
    host.maps(300, "/usr/sbin/nginx", LIB)
    host.stat(300, 2000)
    host.start(400, "/usr/sbin/other", after)
    (host.root / "proc/400/maps").unlink()
    host.start(2, "/none", 0, flags=0x00200040)                 # a kernel thread runs no package's code
    (host.root / "proc/2/maps").unlink()
    host.check()
    assert host.outcome()[0] == outcome
    assert ("(pid 400) has run since before it and could not be read" in host.kept[0]["reason"]) == (outcome == "cannot_tell")


def test_processes_hidden_from_this_account_are_not_read_as_none(host, monkeypatch):
    host.check()
    host.install("libssl3", NEW)
    host.maps(300, "/usr/sbin/nginx", LIB)
    os.rename(host.root / "proc/1", host.root / "proc/hidden")   # as hidepid=2 shows it to another account
    monkeypatch.setattr(fix_proof.os, "geteuid", lambda: 1000)
    facts = fix_proof.Facts(str(host.root), "apt", {}, {300: dict(program="/x", files=set(), stale=set())}, {},
                            (host.kernel, host.kernel, False, []), host.now)
    entry = dict(host.kept[0], targets=[dict(package="libssl3", arch="amd64", by="package", was=OLD, fixed=OLD)])
    assert fix_proof.judge(entry, facts)[0] == "cannot_tell"
    os.rename(host.root / "proc/hidden", host.root / "proc/1")
    facts = fix_proof.Facts(str(host.root), "apt", {}, {n: dict(program="/x", files=set(), stale=set())
                                                       for n in (1, 300)}, {}, (host.kernel, host.kernel, False, []),
                            host.now)
    assert fix_proof.judge(entry, facts)[0] == "fixed"


def test_scripts_an_interpreter_loaded_before_the_fix_cannot_be_told(host):
    host.packages["python3-idna"] = ("all", "python-idna", "3.3-1")
    host.files["python3-idna"] = ["/usr/lib/python3/dist-packages/idna/core.py"]
    host.waiting = {"python3-idna": ("3.3-1", "3.3-1ubuntu0.1")}
    host.start(500, "/usr/bin/python3.10", 100)
    host.check()
    host.install("python3-idna", "3.3-1ubuntu0.1")
    host.check()
    assert host.outcome("python-idna") == ("cannot_tell", None)
    assert "/usr/bin/python3.10 (pid 500)" in host.kept[0]["reason"]
    host.stat(500, 2000)
    host.check()
    assert host.outcome("python-idna") == ("fixed", None)


def test_a_kernel_fix_needs_the_boot(host):
    host.packages["linux-image-amd64"] = ("amd64", "linux-signed-amd64", "6.1.10-1")
    host.files["linux-image-amd64"] = ["/usr/share/doc/linux-image-amd64/changelog.gz"]
    host.waiting = {"linux-image-amd64": ("6.1.10-1", "6.1.20-1")}
    host.check()
    host.install("linux-image-amd64", "6.1.20-1")
    (host.root / "boot/vmlinuz-6.1.0-10-amd64").write_text("")
    host.check()
    assert host.outcome("linux-signed-amd64") == ("still_present", "not_booted") and len(host.kept) == 1
    host.kernel = "6.1.0-10-amd64"
    host.check()
    assert host.outcome("linux-signed-amd64") == ("fixed", None)


def test_a_restart_the_system_asked_for_must_be_seen(host):
    host.check()
    host.install("libssl3", NEW)
    host.stat(300, 2000)
    for name, text in (("reboot-required", ""), ("reboot-required.pkgs", "libssl3\n")):
        (host.root / "run" / name).write_text(text)
    host.check()
    assert host.outcome() == ("still_present", "not_booted")
    (host.root / "run/reboot-required").unlink()                # the note is gone, the machine was not restarted
    host.check()
    assert host.outcome() == ("cannot_tell", None)
    host.boot(int(host.now.timestamp()))
    host.check()
    assert host.outcome() == ("fixed", None)


def test_a_restart_or_a_start_time_that_cannot_be_read_never_proves_a_fix(host):
    """Without the boot time, neither a restart since nor when a program started is known."""
    host.check()
    host.install("libssl3", NEW)
    host.maps(300, "/usr/sbin/nginx", LIB)
    host.stat(300, 2000)
    host.start(400, "/usr/sbin/other", 2000)
    (host.root / "proc/400/maps").unlink()                       # started after the fix, so it hides nothing
    host.check()
    assert host.outcome() == ("fixed", None)
    kept, procs = host.kept[0], {n: dict(program="/x", files=set(), stale=set()) for n in (1, 300)}

    def judged(**changes):
        facts = fix_proof.Facts(str(host.root), "apt", {}, procs, {}, (host.kernel, host.kernel, False, []), host.now)
        return fix_proof.judge(dict(kept, **changes), facts)[0]
    assert judged() == "fixed"
    (host.root / "proc/stat").write_text("cpu 1 2 3\n")
    assert judged() == "cannot_tell", "a program that cannot be read, started at a time that is not known"
    (host.root / "proc/400/stat").unlink()
    (host.root / "proc/400").rename(host.root / "proc/gone")
    assert judged() == "fixed"
    assert judged(reboot_asked=facts_time(host)) == "cannot_tell", "a restart was asked for and none can be seen"


def facts_time(host):
    return host.now.strftime(fix_proof._STAMP)


def test_an_update_no_check_saw_waiting_is_followed_from_its_old_code(host):
    host.waiting = {}
    host.install("libssl3", NEW)
    host.maps(300, "/usr/sbin/nginx", LIB + " (deleted)")
    host.check()
    [entry] = host.kept
    assert host.outcome() == ("still_present", "not_restarted") and entry["security"] is False
    host.maps(300, "/usr/sbin/nginx", LIB)
    host.stat(300, 2000)
    host.check()
    assert host.outcome() == ("fixed", None)


def test_what_cannot_be_read_or_compared_is_cannot_tell(host):
    host.check()
    del host.packages["libssl3"], host.waiting["libssl3"]
    host.check()
    assert host.outcome() == ("cannot_tell", None) and "no longer installed" in host.kept[0]["reason"]
    assert host.kept[0]["closed"], "it can never be told"
    (host.root / "var/lib/dpkg/status").unlink()
    facts = fix_proof.Facts(str(host.root), "apt", {}, {}, {}, (host.kernel, None, False, []), host.now)
    assert fix_proof.judge(host.kept[0], facts)[0] == "cannot_tell"


def test_a_newer_fix_raises_what_an_open_one_must_reach(host):
    host.check()
    host.waiting = {"libssl3": (OLD, NEWER)}
    host.check()
    assert [t["fixed"] for t in host.kept[0]["targets"]] == [NEWER] and len(host.kept) == 1
    host.install("libssl3", NEW)
    host.waiting = {"libssl3": (NEW, NEWER)}
    host.stat(300, 2000)
    host.check()
    assert host.outcome() == ("still_present", "not_installed") and host.kept[0]["targets"][0]["was"] == OLD
    # After a proved fix, the next one is a fix of its own.
    host.install("libssl3", NEWER)
    host.check()
    host.waiting = {"libssl3": (NEWER, "3.0.2-0ubuntu1.18")}
    host.check()
    assert [e["outcome"] for e in host.kept] == ["still_present", "fixed"]


def test_dnf_versions_are_not_compared_so_a_fix_that_left_the_list_cannot_be_told(tmp_path):
    root = tmp_path / "root"
    (root / "proc").mkdir(parents=True)
    repomd = root / "var/cache/dnf/updates/repodata/repomd.xml"
    repomd.parent.mkdir(parents=True)
    repomd.write_text("")
    line = "FEDORA-2026-1a2b3c Important/Sec. openssl-libs-1:3.1.4-2.fc41.x86_64\n"
    fixes = vc.check(str(root), run=lambda argv: (line, ""), release="6.11", followed=[])["fixes"][0]
    assert [(e["key"], e["outcome"]) for e in fixes] == [("openssl-libs", "still_present")]
    repomd.unlink()
    fixes = vc.check(str(root), run=lambda argv: ("", ""), release="6.11", followed=fixes)["fixes"][0]
    assert fixes[0]["outcome"] == "cannot_tell" and not fixes[0]["closed"], "no lists: ask again next time"
    repomd.write_text("")
    fixes = vc.check(str(root), run=lambda argv: ("", ""), release="6.11", followed=fixes)["fixes"][0]
    assert fixes[0]["outcome"] == "cannot_tell" and fixes[0]["closed"]


def test_ended_fixes_are_dropped_after_a_while_and_open_ones_are_not(host):
    host.packages["zlib1g"] = ("amd64", "zlib", "1.2.11-1")
    host.files["zlib1g"] = ["/usr/lib/x86_64-linux-gnu/libz.so.1"]
    host.waiting["zlib1g"] = ("1.2.11-1", "1.2.11-2")
    host.check()
    host.install("libssl3", NEW)
    host.stat(300, 2000)
    host.check()
    assert {e["key"]: e["outcome"] for e in host.kept} == dict(openssl="fixed", zlib="still_present")
    host.now += timedelta(days=fix_proof.KEEP_DAYS + 1)
    host.check()
    assert [e["key"] for e in host.kept] == ["zlib"]


def test_the_history_is_private_and_refused_when_it_cannot_be_trusted(host, tmp_path):
    host.check()
    path = tmp_path / "kept/fix-proof.json"
    assert path.stat().st_mode & 0o777 == 0o600
    good = json.loads(path.read_text())
    for change in (dict(outcome="safe"), dict(files=7), dict(first_seen="yesterday"),
                   dict(targets=[dict(good["fixes"][0]["targets"][0], fixed="not a version!")]), dict(extra=1)):
        path.write_text(json.dumps(dict(good, fixes=[dict(good["fixes"][0], **change)])))
        with pytest.raises(ValueError):
            fix_proof.load(path)
    path.write_text(json.dumps(good))
    path.chmod(0o644)
    with pytest.raises(ValueError, match="mode-600"):
        fix_proof.load(path)


def _built(host, folder, monkeypatch):
    monkeypatch.setattr(security_report, "_live_states", lambda system, runner=None: {})
    report = host.check()
    report["gaps"] = []             # an ordinary account's own gap: what is tested is what the fixes alone say
    report["fixes"] = fix_proof.view(*report["fixes"])
    results.keep("vulns", report, 1 if report["findings"] else 0, folder=folder,
                 now=host.now.strftime("%Y-%m-%dT%H:%M:%SZ"))
    built = security_report.build(folder=folder, system=False, now=host.now)
    return built, next(c for c in built["checks"] if c["check"] == "vulns")


def test_the_report_and_the_hud_say_the_outcome_with_its_evidence(host, tmp_path, monkeypatch):
    built, view = _built(host, tmp_path / "results", monkeypatch)
    assert view["fixes"]["items"] == [] and view["fixes"]["waiting"] == "Not installed yet: openssl."
    assert "Not installed yet: openssl." in security_report.text(built)
    assert "Not installed yet: openssl." in security_report.page(built)
    host.install("libssl3", NEW)
    host.maps(300, "/usr/sbin/nginx", LIB + " (deleted)")
    built, view = _built(host, tmp_path / "results", monkeypatch)
    text, page = security_report.text(built), security_report.page(built)
    assert view["fixes"]["counts"] == dict(still_present=1, cannot_tell=0, fixed=0)
    assert "Fixes followed: 1 still present" in text and "STILL PRESENT openssl" in text
    assert f"Before: libssl3 {OLD} (" in text and f"Now: libssl3 {NEW} (" in text
    assert "Still present</span> <strong>openssl</strong>" in page
    shown = next(c for c in host_checks_view.project(built)["checks"] if c["check"] == "vulns")["fixes"]
    assert shown["items"][0]["outcome"] == "still_present" and shown["more"] == 0


def test_a_fix_that_cannot_be_told_is_never_all_clear(host, tmp_path, monkeypatch):
    _built(host, tmp_path / "results", monkeypatch)
    host.install("libssl3", NEW)
    host.start(400, "/usr/sbin/other", 100)
    (host.root / "proc/400/maps").unlink()
    _, view = _built(host, tmp_path / "results", monkeypatch)
    assert view["findings"] == [] and view["fixes"]["counts"]["cannot_tell"] == 1
    assert view["status_text"].startswith("Nothing found in what it could read")
    assert any("whether 1 fix took effect: openssl" in gap for gap in view["gaps"])


def test_a_kept_result_from_before_or_changed_by_hand_shows_no_outcome(tmp_path):
    assert fix_proof.lines(None) is None and fix_proof.lines(dict(items=3)) is None
    assert fix_proof.lines(dict(items=[7, {}, dict(outcome="safe")])) == []
    assert host_checks_view._fixes(dict(items=[dict(outcome="fixed", name="x")], counts=dict(fixed=1))) is None


def test_the_command_keeps_the_history(host, capsys, monkeypatch):
    from megalodon.cli import main
    host.check()
    real = vc.check
    monkeypatch.setattr(vc, "check", lambda **kw: real(
        str(host.root), run=lambda argv: ("Inst libssl3 [%s] (%s Ubuntu:22.04/jammy-security [amd64])\n" % (OLD, NEW), ""),
        release=host.kernel, **kw))
    for _ in range(2):
        with pytest.raises(SystemExit):
            main(["vulns", "check"])
        printed = json.loads(capsys.readouterr().out)["fixes"]
        assert printed["counts"]["still_present"] == 1 and printed["problem"] is None
        assert "files" not in printed["items"][0]
    os.chmod(os.path.expanduser(fix_proof.DEFAULT_PATH), 0o666)
    with pytest.raises(SystemExit):
        main(["vulns", "check"])
    assert "earlier fixes are not known" in json.loads(capsys.readouterr().out)["fixes"]["problem"]
