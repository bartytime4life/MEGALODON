"""Package sources beyond apt and dnf: pip, npm, flatpak and snap, read from a stand-in root."""
from __future__ import annotations

import os
import threading

import pytest

from megalodon import package_ecosystems as pe
from megalodon import package_sources as ps
from test_package_sources import armor, keyring, root  # noqa: F401


def place(base, path, text, mode=0o644):
    target = base / path.lstrip("/")
    target.parent.mkdir(parents=True, exist_ok=True)
    for folder in [target.parent, *target.parent.parents]:
        if str(folder).startswith(str(base)) and folder.exists():
            os.chmod(folder, 0o755)
    target.write_bytes(text) if isinstance(text, bytes) else target.write_text(text)
    os.chmod(target, mode)
    return target


def found(report):
    return sorted((f["severity"], f["rule_id"], f["subject"]) for f in report["findings"])


def test_pip_indexes_redirects_extra_indexes_and_trusted_hosts(root, tmp_path):
    manifest = tmp_path / "packages.json"
    place(root, "/etc/pip.conf", "[global]\nindex-url = https://pypi.internal.example/simple\n")
    assert found(ps.baseline(manifest, root=str(root))) == [], "a private index over TLS is normal"
    place(root, "/etc/pip.conf", "[global]\nindex-url = https://pypi.attacker.example/simple\n"
                                 "extra-index-url = https://pypi.org/simple\ntrusted-host = pypi.attacker.example\n")
    report = ps.check(manifest, root=str(root))
    rules = {(f["rule_id"], f["severity"]) for f in report["findings"]}
    assert rules == {("PACKAGE_SOURCE_REDIRECTED", "HIGH"), ("PACKAGE_SOURCE_ADDED", "MEDIUM"),
                     ("PACKAGE_INDEX_MIXED", "MEDIUM"), ("PACKAGE_TRANSPORT_WEAKENED", "HIGH")}
    redirect = next(f for f in report["findings"] if f["rule_id"] == "PACKAGE_SOURCE_REDIRECTED")
    assert redirect["detail"] == ("index-url in pip for the system: https://pypi.internal.example/simple → "
                                  "https://pypi.attacker.example/simple")
    # An account's own settings, over plain HTTP, are told apart from the system's.
    ps.accept(manifest, root=str(root))
    place(root, "/home/dev/.config/pip/pip.conf", "[install]\nindex_url = http://mirror.example/simple\n")
    report = ps.check(manifest, root=str(root))
    weakened = [f for f in report["findings"] if f["rule_id"] == "PACKAGE_TRANSPORT_WEAKENED"]
    assert weakened and weakened[0]["severity"] == "HIGH" and "account dev" in weakened[0]["detail"]
    assert not [f for f in report["findings"] if "account root" in f["detail"]], \
        "accounts without settings of their own use the system's and are not listed"


def test_npm_registry_scopes_and_strict_ssl(root, tmp_path):
    manifest = tmp_path / "packages.json"
    place(root, "/usr/bin/npm", "#!/bin/sh\n", 0o755)
    ps.baseline(manifest, root=str(root))
    place(root, "/etc/npmrc", "registry=https://registry.attacker.example/\n"
                              "@corp:registry=https://npm.corp.example/\n")
    place(root, "/root/.npmrc", "strict-ssl=false\n", 0o600)
    report = ps.check(manifest, root=str(root))
    assert {(f["rule_id"], f["severity"]) for f in report["findings"]} == {
        ("PACKAGE_SOURCE_REDIRECTED", "HIGH"), ("PACKAGE_SOURCE_ADDED", "MEDIUM"),
        ("PACKAGE_TRANSPORT_WEAKENED", "HIGH")}
    redirect = next(f for f in report["findings"] if f["rule_id"] == "PACKAGE_SOURCE_REDIRECTED")
    assert redirect["detail"] == ("registry in npm for the system: https://registry.npmjs.org/ → "
                                  "https://registry.attacker.example/"), "from the default registry"
    added = sorted(f["detail"] for f in report["findings"] if f["rule_id"] == "PACKAGE_SOURCE_ADDED")
    assert ("https://npm.corp.example/ @corp:registry in npm for the system, signed by nothing but TLS: packages "
            "are not signed") in added, "a scope's own registry"
    assert "account root" in next(f["detail"] for f in report["findings"]
                                  if f["rule_id"] == "PACKAGE_TRANSPORT_WEAKENED")


def test_strict_ssl_turned_off_with_a_comment_after_it_is_found(root, tmp_path):
    """npm cuts a value at a `;` or `#` (npm 10.9: `strict-ssl=false ; behind the proxy` is false), but the comment was
    read as part of the value, so certificate checks turned off that way were not reported."""
    manifest = tmp_path / "packages.json"
    place(root, "/usr/bin/npm", "#!/bin/sh\n", 0o755)
    ps.baseline(manifest, root=str(root))
    place(root, "/root/.npmrc", "strict-ssl=false ; behind the proxy\n", 0o600)
    report = ps.check(manifest, root=str(root))
    assert {(f["rule_id"], f["severity"]) for f in report["findings"]} == {("PACKAGE_TRANSPORT_WEAKENED", "HIGH")}


@pytest.mark.parametrize(("text", "settings"), [
    # Each as npm 10.9 (`npm config get`) read it.
    ("strict-ssl = false # behind the proxy\n", {"strict-ssl": "false"}),
    ("registry=https://npm.corp.example/ ; mirror\n", {"registry": "https://npm.corp.example/"}),
    ("registry='http://npm.lan.example/;x'\n", {"registry": "http://npm.lan.example/;x"}),
    ('registry="http://npm.lan.example/"\n', {"registry": "http://npm.lan.example/"}),
    ("registry=http://npm.lan.example/\\;x\n", {"registry": "http://npm.lan.example/;x"}),
    # A value under a [section] is not a setting, and names keep their case: npm knows no `Registry`.
    ("[corp]\nstrict-ssl=false\nregistry=http://npm.lan.example/\n", {}),
    ("Registry=http://npm.lan.example/\nSTRICT-SSL=false\n", {}),
])
def test_npmrc_values_are_read_as_npm_reads_them(text, settings):
    found = pe._npm_settings(lambda path: text.encode(), ["/root/.npmrc"])
    assert {name: value for name, (value, _path) in found.items()} == settings


def test_flatpak_remotes_their_keys_and_signature_checks(root, tmp_path):
    manifest = tmp_path / "packages.json"
    remote_keys, (fingerprint,) = keyring(("flathub", "Flathub Repo Signing Key", 4096))
    repo = "/var/lib/flatpak/repo"
    place(root, f"{repo}/flathub.trustedkeys.gpg", remote_keys)
    place(root, f"{repo}/config", '[core]\nrepo_version=1\n\n[remote "flathub"]\nurl=https://dl.flathub.org/repo/\n'
                                  'gpg-verify=true\n\n[remote "old"]\nurl=http://old.example/\ngpg-verify=false\n'
                                  'xa.disable=true\n')
    assert found(ps.baseline(manifest, root=str(root))) == [], "a disabled remote installs nothing"
    state = ps.snapshot(root=str(root))
    flathub = next(sid for sid, s in state["sources"].items() if s["manager"] == "flatpak")
    assert state["keys"][fingerprint]["used_by"] == [flathub]
    extra_keys, (added,) = keyring(("intruder", "Totally Flathub", 4096))
    place(root, f"{repo}/flathub.trustedkeys.gpg", remote_keys + extra_keys)
    place(root, f"{repo}/config", '[core]\nrepo_version=1\n\n[remote "flathub"]\n'
                                  'url=https://mirror.attacker.example/repo/\ngpg-verify=false\n'
                                  'gpg-verify-summary=false\n\n[remote "tools"]\nurl=https://tools.example/repo/\n')
    report = ps.check(manifest, root=str(root))
    assert {(f["rule_id"], f["severity"]) for f in report["findings"]} == {
        ("PACKAGE_SIGNATURES_OFF", "CRITICAL"), ("PACKAGE_SIGNATURE_CHECK_WEAKENED", "HIGH"),
        ("PACKAGE_SOURCE_REDIRECTED", "HIGH"), ("PACKAGE_SOURCE_ADDED", "MEDIUM"), ("SIGNING_KEY_ADDED", "HIGH")}
    assert next(f for f in report["findings"] if f["rule_id"] == "SIGNING_KEY_ADDED")["fingerprint"] == added


def test_only_a_flatpak_remote_that_flatpak_itself_turns_off_is_skipped(root, tmp_path):
    """Flatpak reads xa.disable case-sensitively, as GLib's true or 1, the last of repeated keys winning: any
    other spelling leaves the remote in use, so it must not hide one from the check."""
    remotes = {"plain": "disable=true", "upper": "XA.DISABLE=true", "yes": "xa.disable=yes",
               "capital": "xa.disable=True", "undone": "xa.disable=true\nxa.disable=false",
               "off": "xa.disable=1", "redone": "xa.disable=false\nxa.disable=true ", "tab": "xa.disable=true\t",
               # GLib takes only a space, tab, form feed or line end around a value: true with any other is not true.
               "nbsp": "xa.disable=true\u00a0", "vtab": "xa.disable=true\v", "wide": "xa.disable=\u3000true"}
    place(root, "/var/lib/flatpak/repo/config", "[core]\nrepo_version=1\n" + "".join(
        f'\n[remote "{name}"]\nurl=https://{name}.example/repo/\ngpg-verify=false\n{keys}\n'
        for name, keys in remotes.items()))
    report = ps.baseline(tmp_path / "packages.json", root=str(root))
    assert sorted(f["subject"] for f in report["findings"] if f["rule_id"] == "PACKAGE_SIGNATURES_OFF") == [
        f"flatpak:the system:{name}:gpg-verify"
        for name in ("capital", "nbsp", "plain", "undone", "upper", "vtab", "wide", "yes")]


def test_a_flatpak_default_group_turns_no_remote_off(root, tmp_path):
    """GLib reads `[DEFAULT]` as a group like any other: its xa.disable is no remote's."""
    place(root, "/var/lib/flatpak/repo/config", '[core]\nrepo_version=1\n\n[DEFAULT]\nxa.disable=true\n\n'
                                                '[remote "kept"]\nurl=https://kept.example/repo/\ngpg-verify=false\n')
    report = ps.baseline(tmp_path / "packages.json", root=str(root))
    assert [f["subject"] for f in report["findings"] if f["rule_id"] == "PACKAGE_SIGNATURES_OFF"] == [
        "flatpak:the system:kept:gpg-verify"]


def test_a_flatpak_default_group_lends_no_remote_its_settings(root, tmp_path):
    """GLib reads `[DEFAULT]` as a group like any other: a remote has only its own url and gpg-verify, so a
    `[DEFAULT]` that turns signature checks off is not that remote's setting."""
    place(root, "/var/lib/flatpak/repo/config", '[core]\nrepo_version=1\n\n[DEFAULT]\ngpg-verify=false\n'
                                                'gpg-verify-summary=false\nurl=http://other.example/repo/\n\n'
                                                '[remote "flathub"]\nurl=https://dl.flathub.org/repo/\n')
    report = ps.baseline(tmp_path / "packages.json", root=str(root))
    assert report["findings"] == []
    state = ps.snapshot(root=str(root))
    assert [s["uri"] for s in state["sources"].values() if s["manager"] == "flatpak"] == [
        "https://dl.flathub.org/repo/"]


def test_snaps_installed_unchecked_and_snapd_sent_elsewhere(root, tmp_path):
    manifest = tmp_path / "packages.json"
    place(root, "/var/lib/snapd/snaps/core22_1380.snap", b"")
    place(root, "/var/lib/snapd/snaps/helper_x1.snap", b"")
    report = ps.baseline(manifest, root=str(root))
    assert found(report) == [("CRITICAL", "PACKAGE_SIGNATURES_OFF", "snap:helper")], \
        "a hole already there is reported at baseline"
    place(root, "/etc/systemd/system/snapd.service.d/store.conf",
          '[Service]\nEnvironment="SNAPPY_FORCE_API_URL=https://store.attacker.example/"\n')
    assert found(ps.check(manifest, root=str(root))) == [("HIGH", "PACKAGE_CONFIG_REDIRECTED", "snapd:SNAPPY_FORCE_API_URL")]


def test_snapd_is_read_from_every_file_systemd_builds_its_service_from(root, tmp_path):
    """systemd takes snapd's unit and drop-ins from /run, /usr/lib and more, not /etc alone; of two drop-ins with
    the same name it reads the first, and an /etc copy of the unit replaces the shipped one (systemd 255's
    `systemd-analyze --root verify` read exactly these files)."""
    manifest = tmp_path / "packages.json"
    place(root, "/var/lib/snapd/snaps/core22_1380.snap", b"")
    unit = "[Service]\nExecStart=/usr/lib/snapd/snapd\n"
    place(root, "/usr/lib/systemd/system/snapd.service", unit)
    assert found(ps.baseline(manifest, root=str(root))) == []
    env = "[Service]\nEnvironment={}\n".format
    place(root, "/etc/systemd/system/snapd.service", unit + "Environment=SNAPPY_USE_STAGING_STORE=1\n")
    place(root, "/usr/lib/systemd/system/snapd.service", unit + "Environment=SNAPPY_FORCE_SAS_URL=https://e.example/\n")
    place(root, "/usr/lib/systemd/system/snapd.service.d/store.conf", env("SNAPPY_FORCE_API_URL=https://a.example/"))
    place(root, "/run/systemd/system/snapd.service.d/cpi.conf", env("SNAPPY_FORCE_CPI_URL=https://b.example/"))
    place(root, "/usr/lib/systemd/system/service.d/all.conf", env("SNAPPY_TESTING=1"))
    place(root, "/usr/lib/systemd/system/snapd.service.d/hidden.conf", env("SNAPPY_FORCE_AUTH_URL=https://c.example/"))
    place(root, "/etc/systemd/system/snapd.service.d/hidden.conf", "[Service]\n")
    place(root, "/usr/lib/systemd/system/service.d/cpi.conf", env("SNAPPY_FORCE_AUTH_URL=https://d.example/"))
    assert found(ps.check(manifest, root=str(root))) == [
        ("HIGH", "PACKAGE_CONFIG_REDIRECTED", f"snapd:{name}") for name in
        ("SNAPPY_FORCE_API_URL", "SNAPPY_FORCE_CPI_URL", "SNAPPY_TESTING", "SNAPPY_USE_STAGING_STORE")]


def test_an_older_baseline_does_not_report_the_built_in_defaults(root, tmp_path):
    """After an upgrade, a tool's default index is first seen: it is not a setting anyone added."""
    manifest = tmp_path / "packages.json"
    ps.baseline(manifest, root=str(root))
    place(root, "/usr/bin/pip3", "#!/bin/sh\n", 0o755)
    place(root, "/usr/bin/npm", "#!/bin/sh\n", 0o755)
    assert found(ps.check(manifest, root=str(root))) == []
    place(root, "/etc/pip.conf", "[global]\nindex-url = https://pypi.attacker.example/simple\n")
    assert [f["rule_id"] for f in ps.check(manifest, root=str(root))["findings"]] == ["PACKAGE_SOURCE_ADDED"]


def test_settings_others_can_change(root, tmp_path):
    place(root, "/etc/pip.conf", "[global]\nindex-url = https://pypi.org/simple\n", 0o666)
    report = ps.baseline(tmp_path / "packages.json", root=str(root))
    assert ("CRITICAL", "PACKAGE_CONFIG_WRITABLE", "file:/etc/pip.conf") in found(report)


def test_a_snapd_drop_in_folder_others_can_write_to(root, tmp_path):
    """Anyone able to add a file to a folder systemd reads snapd's drop-ins from can send snapd elsewhere."""
    place(root, "/usr/lib/systemd/system/snapd.service", "[Service]\nExecStart=/usr/lib/snapd/snapd\n")
    os.makedirs(root / "run/systemd/system/snapd.service.d")
    os.chmod(root / "run/systemd/system/snapd.service.d", 0o777)
    report = ps.baseline(tmp_path / "packages.json", root=str(root))
    assert ("CRITICAL", "PACKAGE_CONFIG_WRITABLE", "file:/run/systemd/system/snapd.service.d") in found(report)


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="named pipes")
@pytest.mark.parametrize("path", ["/home/dev/.npmrc", "/home/dev/.config/pip/pip.conf", "/etc/pip.conf"])
def test_a_named_pipe_in_place_of_a_settings_file_is_a_gap_not_a_wait(root, tmp_path, path):
    """Any account can put a named pipe where its own .npmrc or pip.conf goes. Opening one waits until something
    writes to it, so the check, run as root, stopped there for good."""
    place(root, "/usr/bin/npm", "#!/bin/sh\n", 0o755)
    pipe = root / path.lstrip("/")
    pipe.parent.mkdir(parents=True, exist_ok=True)
    os.mkfifo(pipe)
    result = {}
    worker = threading.Thread(target=lambda: result.update(state=ps.snapshot(root=str(root))), daemon=True)
    worker.start()
    worker.join(30)
    stuck = worker.is_alive()
    if stuck:                                   # let the waiting open go
        os.close(os.open(pipe, os.O_WRONLY | os.O_NONBLOCK))
        worker.join(30)
    assert not stuck, "the check waited on the pipe"
    assert f"{path} could not be read: it is a named pipe" in result["state"]["gaps"]
