"""Packaged programs on RPM, pacman and apk systems, checked against each manager's own record.

The records are shaped as rpm 6 and 4.14, pacman 7.1 and apk-tools 3 wrote them in stock containers."""
from __future__ import annotations

import base64
import gzip
import hashlib
import os

import pytest

from megalodon import binary_integrity as bi
from megalodon import package_files

ME = os.geteuid()
MANAGERS = ["rpm", "pacman", "apk"]
CONTENT = {"/usr/bin/sshd": b"\x7fELF sshd", "/usr/bin/tool": b"\x7fELF tool", "/usr/lib/libcrypt.so.2.0.0": b"libcrypt",
           "/usr/lib/tool.conf": b"a=1", "/usr/share/man/man8/libnss_x.so.2.8.gz": b"page", "/etc/tool": b"b=2"}
LINKS = {"/usr/lib/libcrypt.so.2": "libcrypt.so.2.0.0", "/usr/bin/sh": "sshd"}


class System:
    def __init__(self, root, manager, algorithm="sha256"):
        self.root, self.manager, self.algorithm, self.rpm = root, manager, algorithm, ""
        (root / "usr/bin").mkdir(parents=True)
        os.symlink("usr/bin", root / "bin")
        for path, data in CONTENT.items():
            self.write(path, data)
        for path, target in LINKS.items():
            os.symlink(target, root / path[1:])
        self.record()

    def write(self, path, data):
        target = self.root / path[1:]
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        target.chmod(0o755 if "/bin/" in path else 0o644)

    def record(self, version="1.0-1", **changed):
        content = {**CONTENT, **changed}

        def digest(data):
            return hashlib.new(self.algorithm, data).hexdigest()
        if self.manager == "rpm":
            (self.root / "usr/lib/sysimage/rpm").mkdir(parents=True, exist_ok=True)
            (self.root / "usr/lib/sysimage/rpm/rpmdb.sqlite").write_text("")
            number = {v: k for k, v in package_files.RPM_DIGESTS.items() if k != "(none)"}[self.algorithm]
            version, release = version.split("-")
            rows = [("33261" if "/bin/" in p else "33188", "17" if p.endswith((".conf", "/tool")) and "/bin" not in p
                     else "0", "4294967295", "0", "", p, digest(d)) for p, d in content.items()]
            rows += [("41471", "0", "4294967295", "0", target, p, "") for p, target in LINKS.items()]
            rows += [("33261", "64", "4294967295", "0", "", "/usr/bin/ghost", ""),            # %ghost
                     ("33261", "0", "4294967295", "2", "", "/usr/bin/not-installed", "0" * 64),
                     ("33261", "0", "4294967294", "0", "", "/usr/bin/changes", "0" * 64)]     # %verify(not filedigest)
            self.write("/usr/bin/changes", b"anything")
            self.rpm = "".join("\t".join(("tool", f"0:{version}-{release}", "x86_64", number, d, mode, flags, verify,
                                          state, link, p)) + "\n" for mode, flags, verify, state, link, p, d in rows)
        elif self.manager == "pacman":
            folder = self.root / f"var/lib/pacman/local/tool-{version}"
            for old in folder.parent.glob("*"):
                for file in old.iterdir():
                    file.unlink()
                old.rmdir()
            folder.mkdir(parents=True)
            lines = ["#mtree", "/set type=file uid=0 gid=0 mode=644", "./.PKGINFO time=1.0 size=1 sha256digest=" + "0" * 64,
                     "./usr time=1.0 mode=755 type=dir"]
            lines += [f"./{p[1:]} time=1.0 size={len(d)} sha256digest={digest(d)}".replace("tool.conf", r"tool\056conf")
                      for p, d in content.items()]
            lines += [f"./{p[1:]} time=1.0 type=link link={target}" for p, target in LINKS.items()]
            (folder / "mtree").write_bytes(gzip.compress("\n".join(lines).encode()))
            (folder / "files").write_text("%FILES%\nusr/\nusr/bin/sshd\n\n%BACKUP%\nusr/lib/tool.conf\t0123\n\n")
        else:
            code = {"sha1": "Q1", "sha256": "Q2"}[self.algorithm]
            lines = ["C:Q1xxx", "P:tool", f"V:{version.replace('-', '-r')}", "A:x86_64"]
            entries = {**content, **{p: t.encode() for p, t in LINKS.items()}}
            for path, data in entries.items():
                folder, _, name = path[1:].rpartition("/")
                lines += [f"F:{folder}", f"R:{name}", "a:0:0:755",
                          f"Z:{code}{base64.b64encode(bytes.fromhex(digest(data))).decode()}"]
            path = self.root / "lib/apk/db/installed"
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("\n".join(lines) + "\n\n")

    def options(self, **more):
        return dict(root=str(self.root), owner_uid=ME, runner=lambda argv: (self.rpm, ""), **more)

    def verify(self, **more):
        return bi.verify(**self.options(**more))


@pytest.fixture(params=["rpm", "pacman", "apk"])
def system(request, tmp_path):
    return System(tmp_path / "root", request.param)


def found(report):
    return [(f["rule_id"], f["severity"], f["path"]) for f in report["findings"]]


def test_a_stock_system_gives_nothing(system):
    report = system.verify()
    assert report["findings"] == [] and report["gaps"] == []
    assert report["packaged"] == 3, "sshd, tool and libcrypt; `changes` is not judged by content"


def test_a_changed_program_and_library_are_found(system):
    system.write("/usr/bin/sshd", b"\x7fELF evil")
    system.write("/usr/lib/libcrypt.so.2.0.0", b"evil")
    system.write("/usr/bin/tool", b"evil")
    assert found(system.verify()) == [("PACKAGE_MISMATCH", "CRITICAL", "/usr/bin/sshd"),
                                      ("PACKAGE_MISMATCH", "CRITICAL", "/usr/lib/libcrypt.so.2.0.0"),
                                      ("PACKAGE_MISMATCH", "HIGH", "/usr/bin/tool")]


def test_a_link_that_points_elsewhere_is_found(system):
    link = system.root / "usr/lib/libcrypt.so.2"
    link.unlink()
    os.symlink("/tmp/evil.so", link)
    report = system.verify()
    assert found(report) == [("PACKAGE_MISMATCH", "CRITICAL", "/usr/lib/libcrypt.so.2")]
    assert report["findings"][0]["detail"]["replaced_by_link"] == "/tmp/evil.so"


def test_a_file_in_a_links_place_and_a_link_in_a_files_place_are_found(system):
    (system.root / "usr/bin/sh").unlink()
    system.write("/usr/bin/sh", b"evil")
    (system.root / "usr/bin/tool").unlink()
    os.symlink("/tmp/evil", system.root / "usr/bin/tool")
    assert found(system.verify()) == [("PACKAGE_MISMATCH", "CRITICAL", "/usr/bin/sh"),
                                      ("PACKAGE_MISMATCH", "HIGH", "/usr/bin/tool")]


def test_a_removed_program_is_low_and_a_stripped_page_is_nothing(system):
    (system.root / "usr/bin/tool").unlink()
    (system.root / "usr/share/man/man8/libnss_x.so.2.8.gz").unlink()
    assert found(system.verify()) == [("PACKAGE_FILE_MISSING", "LOW", "/usr/bin/tool")]


def test_changed_configuration_is_nothing(system):
    """Even where it could be run: RPM and pacman say which files are configuration, and /etc is never judged."""
    system.write("/etc/tool", b"mine")
    if system.manager != "apk":                          # apk marks only what lies in /etc
        system.write("/usr/lib/tool.conf", b"mine")
        (system.root / "usr/lib/tool.conf").chmod(0o755)
    assert system.verify()["findings"] == []


def test_a_baseline_tells_an_upgrade_from_an_edited_record(system, tmp_path):
    manifest = tmp_path / "kept/binaries.json"
    bi.baseline(manifest, **system.options())
    system.write("/usr/bin/tool", b"new")
    system.record(**{"/usr/bin/tool": b"new"})
    assert found(bi.check(manifest, **system.options())) == [("PACKAGE_RECORD_CHANGED", "HIGH", "/usr/bin/tool")]
    system.record("2.0-1", **{"/usr/bin/tool": b"new"})
    report = bi.check(manifest, **system.options())
    assert report["findings"] == [] and [u["path"] for u in report["updated"]] == ["/usr/bin/tool"]


def test_a_baseline_from_before_these_packages_were_read_does_not_flood(system, tmp_path):
    """Older versions kept every program here as belonging to no package."""
    import json
    manifest = tmp_path / "kept/binaries.json"
    bi.baseline(manifest, **system.options())
    old = json.loads(manifest.read_text())
    for entry in old["files"].values():
        entry.pop("package", None)
        entry.pop("package_md5", None)
    manifest.write_text(json.dumps(old))
    assert bi.check(manifest, **system.options())["findings"] == []


def test_apks_older_checksum(tmp_path):
    system = System(tmp_path / "root", "apk", "sha1")
    assert system.verify()["findings"] == [] and system.verify()["packaged"] == 3
    system.write("/usr/bin/sshd", b"evil")
    assert found(system.verify()) == [("PACKAGE_MISMATCH", "CRITICAL", "/usr/bin/sshd")]


# ------------------------------------------------------------------ what could not be read is said

def test_rpm_that_fails_is_a_gap(tmp_path):
    system = System(tmp_path / "root", "rpm")
    options = dict(system.options(), runner=lambda argv: (None, "cannot open Packages database"))
    report = bi.verify(**options)
    assert report["packaged"] == 0 and len(report["gaps"]) == 1
    assert "not verified" in report["gaps"][0] and "cannot open" in report["gaps"][0]
    empty = bi.verify(**dict(options, runner=lambda argv: ("", "")))
    assert "lists no files" in empty["gaps"][0]


def test_rpm_is_asked_about_the_tree_being_looked_at(tmp_path):
    system, asked = System(tmp_path / "root", "rpm"), []
    bi.verify(**dict(system.options(), runner=lambda argv: (asked.append(argv), (system.rpm, ""))[1]))
    assert asked[0][:3] == ["rpm", "--dbpath", str((system.root / "usr/lib/sysimage/rpm").resolve())]


def test_an_unknown_rpm_checksum_is_a_gap(tmp_path):
    system = System(tmp_path / "root", "rpm")
    system.rpm = system.rpm.replace("\tx86_64\t8\t", "\tx86_64\t99\t")
    assert any("checksum this version does not know" in gap for gap in system.verify()["gaps"])


@pytest.mark.parametrize("harm", ["cut", "text", "missing", "no files"])
def test_a_damaged_pacman_record_is_a_gap(tmp_path, harm):
    system = System(tmp_path / "root", "pacman")
    folder = next((system.root / "var/lib/pacman/local").iterdir())
    raw = (folder / "mtree").read_bytes()
    if harm == "cut":
        (folder / "mtree").write_bytes(raw[:len(raw) // 2])
    elif harm == "text":
        (folder / "mtree").write_bytes(b"not gzip")
    else:
        (folder / ("mtree" if harm == "missing" else "files")).unlink()
    assert any("could not be read: tool" in gap for gap in system.verify()["gaps"])


def test_a_package_apk_marks_as_broken_is_a_gap_and_not_a_finding(tmp_path):
    system = System(tmp_path / "root", "apk")
    path = system.root / "lib/apk/db/installed"
    path.write_text(path.read_text().replace("A:x86_64", "A:x86_64\nf:f"))
    system.write("/usr/bin/sshd", b"half")
    report = system.verify()
    assert report["findings"] == [] and "not fully installed" in report["gaps"][0]


@pytest.mark.parametrize("text", ["", "R:x\nZ:Q1AAAA\n", "P:a\nF:usr/bin\nR:x\nZ:Q1!!\n", "P:a\nR:x\nZ:Q9" + "A" * 27 + "=\n",
                                  "Z:Q1\n\n\n\nF:\nR:\n"])
def test_an_odd_apk_record_does_not_stop_the_check(text):
    assert all(not item.algorithm for item in package_files.apk_files(text, []))


def test_an_odd_rpm_answer_does_not_stop_the_check():
    good = "a\t0:1-1\tx\t8\t" + "0" * 64 + "\t33261\t0\t4294967295\t0\t\t/usr/bin/a"
    lines = [good, good.replace("33261", "x"), good + "\t", "a\tb", good.replace("/usr", "usr")]
    assert [item.path for item in package_files.rpm_files("\n".join(lines), [])] == ["/usr/bin/a"]
