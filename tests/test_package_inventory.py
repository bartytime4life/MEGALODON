"""Installed packages as CycloneDX 1.7, checked against the official schema.

The records are shaped as dpkg, rpm, pacman and apk wrote them in stock containers."""
from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path

from jsonschema import Draft7Validator, FormatChecker
import pytest
from referencing import Registry, Resource

from megalodon import cli, package_inventory as pi

SCHEMAS = Path(__file__).parent / "fixtures/export-standards"
NOW = datetime(2026, 12, 28, 12, 0, tzinfo=timezone.utc)
SERIAL = "3e671687-395b-41f5-a30f-a58921a69b79"
OS = {"dpkg": 'NAME="Ubuntu"\nID=ubuntu\nVERSION_ID="24.04"\n', "rpm": 'NAME="Fedora Linux"\nID=fedora\nVERSION_ID=43\n',
      "pacman": 'NAME="Arch Linux"\nID=arch\nBUILD_ID=rolling\n', "apk": 'NAME="Alpine Linux"\nID=alpine\nVERSION_ID=3.23.2\n'}
RPM = ("bash\t0\t5.3.0-2.fc43\tx86_64\tbash-5.3.0-2.fc43.src.rpm\n"
       "openssl-libs\t1\t3.5.4-1.fc43\tx86_64\topenssl-3.5.4-1.fc43.src.rpm\n"
       "gpg-pubkey\t(none)\tabc-def\t(none)\t(none)\n")


@pytest.fixture(scope="module")
def official():
    found = {name: json.loads((SCHEMAS / f"{name}.schema.json").read_text())
             for name in ("bom-1.7", "spdx", "jsf-0.82", "cryptography-defs")}
    registry = Registry().with_resources([(s["$id"], Resource.from_contents(s)) for s in found.values()])
    return Draft7Validator(found["bom-1.7"], registry=registry, format_checker=FormatChecker())


def machine(root, manager):
    (root / "etc").mkdir()
    (root / "etc/os-release").write_text(OS[manager])
    if manager == "dpkg":
        (root / "var/lib/dpkg").mkdir(parents=True)
        (root / "var/lib/dpkg/status").write_text(
            "Package: bash\nStatus: install ok installed\nArchitecture: amd64\nVersion: 5.2.21-2ubuntu4\n\n"
            "Package: libssl3t64\nStatus: install ok installed\nArchitecture: amd64\nSource: openssl\n"
            "Version: 1:3.0.13+dfsg-0ubuntu3~1\n\n"
            "Package: half\nStatus: install ok half-configured\nArchitecture: all\nVersion: 1\n\n"
            "Package: gone\nStatus: deinstall ok config-files\nArchitecture: all\nVersion: 1\n")
    elif manager == "rpm":
        (root / "usr/lib/sysimage/rpm").mkdir(parents=True)
        (root / "usr/lib/sysimage/rpm/rpmdb.sqlite").write_text("")
    elif manager == "pacman":
        for name, version, base in (("bash", "5.3.9-1", "bash"), ("gcc-libs", "15.2.1+r604-1", "gcc")):
            folder = root / f"var/lib/pacman/local/{name}-{version}"
            folder.mkdir(parents=True)
            (folder / "desc").write_text(f"%NAME%\n{name}\n\n%VERSION%\n{version}\n\n%BASE%\n{base}\n\n%ARCH%\nx86_64\n\n")
    else:
        (root / "lib/apk/db").mkdir(parents=True)
        (root / "lib/apk/db/installed").write_text(
            "C:Q1x=\nP:busybox\nV:1.37.0-r30\nA:x86_64\no:busybox\nF:bin\nR:busybox\n\n"
            "C:Q1x=\nP:libssl3\nV:3.5.4-r0\nA:x86_64\no:openssl\n\n")
    return root


def look(root, rpm=(RPM, "")):
    found, managers, gaps = pi.packages(root, lambda argv: rpm)
    return pi.build(found, managers, gaps, pi.os_release(root), now=NOW, serial=SERIAL)


@pytest.mark.parametrize("manager,expected", [
    ("dpkg", {"pkg:deb/ubuntu/bash@5.2.21-2ubuntu4?arch=amd64&distro=ubuntu-24.04",
              "pkg:deb/ubuntu/half@1?arch=all&distro=ubuntu-24.04",
              "pkg:deb/ubuntu/libssl3t64@1:3.0.13%2Bdfsg-0ubuntu3~1?arch=amd64&distro=ubuntu-24.04"}),
    ("rpm", {"pkg:rpm/fedora/bash@5.3.0-2.fc43?arch=x86_64&distro=fedora-43",
             "pkg:rpm/fedora/openssl-libs@3.5.4-1.fc43?arch=x86_64&distro=fedora-43&epoch=1"}),
    ("pacman", {"pkg:alpm/arch/bash@5.3.9-1?arch=x86_64&distro=arch",
                "pkg:alpm/arch/gcc-libs@15.2.1%2Br604-1?arch=x86_64&distro=arch"}),
    ("apk", {"pkg:apk/alpine/busybox@1.37.0-r30?arch=x86_64&distro=alpine-3.23.2",
             "pkg:apk/alpine/libssl3@3.5.4-r0?arch=x86_64&distro=alpine-3.23.2"})])
def test_each_managers_packages_are_listed_in_a_valid_file(tmp_path, official, manager, expected):
    document, summary = look(machine(tmp_path, manager))
    assert [e.message for e in official.iter_errors(document)] == []
    assert {c["purl"] for c in document["components"]} == expected
    assert summary["packages"] == len(expected) and summary["by_manager"] == {manager: len(expected)}
    assert summary["gaps"] == [] and document["metadata"]["component"]["name"] in OS[manager]
    sources = {p["value"] for c in document["components"] for p in c["properties"] if p["name"] == "megalodon:source"}
    assert sources == {"gcc" if manager == "pacman" else "openssl"}


def test_the_schema_check_can_fail(tmp_path, official):
    document, _ = look(machine(tmp_path, "apk"))
    document["components"][0]["type"] = "package"
    document["colour"] = "red"
    assert len(list(official.iter_errors(document))) == 2


def test_the_file_says_what_it_is_not(tmp_path):
    document, summary = look(machine(tmp_path, "dpkg"))
    said = {p["name"]: p["value"] for p in document["metadata"]["properties"]}
    assert "does not say that any of it is safe" in said["megalodon:statement"] and "Snap" in said["megalodon:not_covered"]
    assert document["compositions"] == [{"aggregate": "incomplete", "assemblies": ["operating-system"]}]
    assert summary["not_fully_installed"] == ["half"]


def test_a_list_that_cannot_be_read_is_a_gap_in_the_file_too(tmp_path, official):
    machine(tmp_path, "apk")
    (tmp_path / "var/lib/rpm").mkdir(parents=True)
    (tmp_path / "var/lib/rpm/rpmdb.sqlite").write_text("")
    document, summary = look(tmp_path, rpm=(None, "database is locked"))
    assert summary["by_manager"] == {"rpm": 0, "apk": 2} and "database is locked" in summary["gaps"][0]
    assert [p["value"] for p in document["metadata"]["properties"] if p["name"] == "megalodon:gap"] == summary["gaps"]
    assert list(official.iter_errors(document)) == []


@pytest.mark.parametrize("manager,path,text", [
    ("pacman", "var/lib/pacman/local/bash-5.3.9-1/desc", "%NAME%\nbash\n"),
    ("apk", "lib/apk/db/installed", "P:busybox\nV:1\n\nP:nothing\n\n")])
def test_a_damaged_record_is_a_gap(tmp_path, manager, path, text):
    machine(tmp_path, manager)
    (tmp_path / path).write_text(text)
    _, summary = look(tmp_path)
    assert summary["packages"] == 1 and len(summary["gaps"]) == 1


def test_no_package_list_writes_nothing(tmp_path):
    with pytest.raises(pi.InventoryError, match="no dpkg, RPM, pacman or apk list"):
        pi.export(tmp_path / "out.json", root=tmp_path / "empty")
    (tmp_path / "apk").mkdir()
    root = machine(tmp_path / "apk", "apk")
    (root / "lib/apk/db/installed").write_text("")
    with pytest.raises(pi.InventoryError):
        pi.export(tmp_path / "out.json", root=root)
    assert not (tmp_path / "out.json").exists()


def test_the_command_writes_a_private_file_once(tmp_path, monkeypatch, capsys, official):
    (tmp_path / "root").mkdir()
    root = machine(tmp_path / "root", "pacman")
    (root / "var/lib/pacman/local/bash-5.3.9-1/desc").write_bytes(b"%NAME%\nba\xffsh\n\n%VERSION%\n5\n")
    real = pi.export
    monkeypatch.setattr(pi, "export", lambda path: real(path, root=root))
    out = tmp_path / "packages.cdx.json"
    codes = []
    for _ in range(2):
        with pytest.raises(SystemExit) as stop:
            cli.main(["packages", "inventory", str(out)])
        codes.append(stop.value.code)
    shown = capsys.readouterr()
    assert codes == [0, 2] and "already exists" in shown.err and json.loads(shown.out)["packages"] == 2
    assert list(official.iter_errors(json.loads(out.read_text()))) == [] and out.stat().st_mode & 0o777 == 0o600
