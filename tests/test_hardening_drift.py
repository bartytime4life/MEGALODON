"""Hardening drift: weakened review checks, file capabilities and root's search path, from a stand-in root."""
from __future__ import annotations

import json
import os
import struct

import pytest

from megalodon import cli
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


@pytest.mark.parametrize("text, found", [
    ("ENV_SUPATH\tPATH=/tmp/a:/usr/bin\n", ("ENV_SUPATH", "/tmp/a:/usr/bin")),
    ("ENV_ROOTPATH\tPATH=/tmp/b:/usr/bin\n", ("ENV_ROOTPATH", "/tmp/b:/usr/bin")),
    ('ENV_SUPATH\t"PATH=/tmp/c:/usr/bin"\nenv_supath=PATH="/tmp/d" # note\n', ("ENV_SUPATH", "/tmp/d")),
    ("ENV_ROOTPATH\tPATH=/tmp/e\nENV_SUPATH\t/tmp/f\n", ("ENV_SUPATH", "/tmp/f")),
    ("#ENV_SUPATH PATH=/tmp/g\nENV_SUPATHX PATH=/tmp/h\n", None),
    # su reads a line with fgets: only \n ends one, and a \r, \f, \v or \x1c inside a line stays in its value
    ("ENV_SUPATH PATH=/usr/bin:/bin\r:/srv/w\n", ("ENV_SUPATH", "/usr/bin:/bin\r:/srv/w")),
    ("ENV_SUPATH PATH=/usr/bin:/bin\f:/srv/w\n", ("ENV_SUPATH", "/usr/bin:/bin\f:/srv/w")),
    ("ENV_SUPATH PATH=/usr/bin:/bin\v:/srv/w\n", ("ENV_SUPATH", "/usr/bin:/bin\v:/srv/w")),
    ("ENV_SUPATH PATH=/usr/bin:/bin\x1c:/srv/w\n", ("ENV_SUPATH", "/usr/bin:/bin\x1c:/srv/w")),
    ("ENV_SUPATH PATH=/usr/bin:/bin\x85:/srv/w\n", ("ENV_SUPATH", "/usr/bin:/bin\x85:/srv/w")),
    ("ENV_SUPATH PATH=/srv/w\rENV_SUPATH PATH=/usr/bin\n", ("ENV_SUPATH", "/srv/w\rENV_SUPATH PATH=/usr/bin")),
    ("X=1\fENV_SUPATH PATH=/srv/w\n", None),
    ("X\rENV_SUPATH PATH=/srv/w\n", None),
    ("ENV_SUPATH\x1cPATH=/srv/w\n", None),                       # \x1c is no space to C: one long name
    ("ENV_SUPATH PATH=/usr/bin\r\n", ("ENV_SUPATH", "/usr/bin")),  # a space at the end goes
])
def test_login_defs_is_read_as_su_reads_it(text, found):
    """Each case as util-linux 2.39's su sets root's PATH from it (run with the file bound over /etc/login.defs)."""
    assert hd._login_defs_path(text) == ([(f"/etc/login.defs {found[0]}", found[1])] if found else [])


def test_a_root_path_login_defs_sets_only_as_env_rootpath_counts(root, tmp_path):
    manifest = tmp_path / "hardening.json"
    hd.baseline(manifest, root=str(root), review=reviewer(GOOD), budget=30)
    (root / "srv/su").mkdir(parents=True)
    os.chmod(root / "srv/su", 0o777)
    (root / "etc/login.defs").write_text("ENV_PATH\tPATH=/usr/bin\nENV_ROOTPATH\tPATH=/usr/bin:/srv/su\n")
    assert rules(hd.check(manifest, review=reviewer(GOOD), budget=30)) == [
        ("CRITICAL", "PATH_FOLDER_WRITABLE", "file:/srv/su")]


def test_a_carriage_return_in_login_defs_does_not_end_the_line(root, tmp_path):
    manifest = tmp_path / "hardening.json"
    hd.baseline(manifest, root=str(root), review=reviewer(GOOD), budget=30)
    (root / "srv/su").mkdir(parents=True)
    os.chmod(root / "srv/su", 0o777)
    (root / "etc/login.defs").write_bytes(b"ENV_SUPATH\tPATH=/usr/bin:/bin\r:/srv/su\n")
    assert rules(hd.check(manifest, review=reviewer(GOOD), budget=30)) == [
        ("CRITICAL", "PATH_FOLDER_WRITABLE", "file:/srv/su")]


def test_capability_values_are_decoded():
    assert hd.capabilities(cap_value(SETUID, BPF)) == (["BPF", "SETUID"], True)
    assert hd.capabilities(cap_value(NET_RAW, effective=False)) == (["NET_RAW"], False)
    assert hd.capabilities(struct.pack("<III", 0x01000001, 1 << SETUID, 0)) == (["SETUID"], True)   # version 1
    assert hd.capabilities(b"\x00" * 4) is None


@pytest.mark.parametrize("raw, decoded", [
    (struct.pack("<IIIIII", 0x03000001, 1 << SETUID, 0, 0, 0, 0), (["SETUID"], True)),      # version 3, root ID 0
    # A rootless container's own: root ID 100000 is that namespace's root, not this system's.
    (struct.pack("<IIIIII", 0x03000001, 1 << SETUID, 0, 0, 0, 100000), None),
    (cap_value(SETUID) + b"\x00\x00\x00\x00", None),                     # version 2 is exactly 20 bytes
    (struct.pack("<IIIII", 0x01000001, 1 << SETUID, 0, 0, 0), None),        # version 1 is exactly 12
    (struct.pack("<III", 0x04000001, 1 << SETUID, 0), None),                # no such version
    (struct.pack("<IIIII", 0x00000001, 1 << SETUID, 0, 0, 0), None),
])
def test_capability_values_are_read_as_the_kernel_reads_them(raw, decoded):
    assert hd.capabilities(raw) == decoded


def test_a_rootless_container_s_own_capabilities_are_not_this_system_s(root, monkeypatch):
    # Podman's rootless storage keeps an image's newuidmap with cap_setuid for the container's root (uid 100000 here):
    # run from this system it gets nothing, so it is no way to root here.
    layer = root / "home/dev/.local/share/containers/storage/overlay/abc/diff/usr/bin"
    layer.mkdir(parents=True)
    (layer / "newuidmap").write_text("")
    real_getxattr = os.getxattr

    def getxattr(path, name, *, follow_symlinks=True):
        if name == "security.capability" and str(path).endswith("/newuidmap"):
            return struct.pack("<IIIIII", 0x03000001, 1 << SETUID, 0, 0, 0, 100000)
        if name == "security.capability" and str(path).endswith("/usr/bin/tool"):
            return struct.pack("<IIIIII", 0x03000001, 1 << SETUID, 0, 0, 0, 0)
        return real_getxattr(path, name, follow_symlinks=follow_symlinks)
    monkeypatch.setattr(hd.os, "getxattr", getxattr)
    found, _gaps = hd.file_capabilities(str(root), budget=30)
    assert found == {"/usr/bin/tool": dict(caps=["SETUID"], effective=True)}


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


def test_a_search_path_entry_holding_a_nul_byte_does_not_stop_the_check(root):
    """No path holds a NUL byte, so os.stat refuses one with ValueError, not OSError: `secure_path="/x\\0..."`
    stopped the whole hardening check with a traceback. The entry names no folder; the others are still checked."""
    (root / "etc/sudoers.d/odd").write_bytes(b'Defaults secure_path="/opt/tools\x00/bin:/usr/bin"\n')
    os.chmod(root / "opt/tools", 0o777)
    folders, _programs, relative = hd.search_path(str(root))
    assert "/opt/tools" in folders and folders["/opt/tools"]["set_in"] == "/etc/environment"
    assert relative == {}


def test_a_sudoers_file_sudo_passes_over_sets_no_search_path(root, tmp_path):
    """sudo 1.9.15's includedir reads `dev` and passes over `dev.bak`, `dev~` and `dev.conf` (visudo -c lists them)."""
    manifest = tmp_path / "hardening.json"
    hd.baseline(manifest, root=str(root), review=reviewer(GOOD), budget=30)
    for name, folder in (("dev.bak", "old"), ("dev~", "editor"), ("dev.conf", "conf"), ("dev", "dev")):
        (root / "srv" / folder).mkdir(parents=True)
        os.chmod(root / "srv" / folder, 0o777)
        (root / "etc/sudoers.d" / name).write_text(f'Defaults env_reset, secure_path="/usr/bin:/srv/{folder}"\n')
    assert rules(hd.check(manifest, review=reviewer(GOOD), budget=30)) == [
        ("CRITICAL", "PATH_FOLDER_WRITABLE", "file:/srv/dev")]


def test_a_search_path_in_a_file_sudoers_includes_counts(root, tmp_path):
    """sudo reads what `@include` and `#includedir` name, in place (sudo 1.9.15's cvtsudoers shows their Defaults)."""
    manifest = tmp_path / "hardening.json"
    (root / "etc/sudoers").write_text('Defaults\tsecure_path="/usr/local/bin:/usr/bin"\n'
                                      '@include sudoers.local\n#includedir /etc/sudoers.site\n')
    hd.baseline(manifest, root=str(root), review=reviewer(GOOD), budget=30)
    for folder in ("local", "site"):
        (root / "srv" / folder).mkdir(parents=True)
        os.chmod(root / "srv" / folder, 0o777)
    (root / "etc/sudoers.local").write_text('Defaults secure_path="/usr/bin:/srv/local"\n')
    (root / "etc/sudoers.site").mkdir()
    (root / "etc/sudoers.site/ops").write_text('Defaults:root secure_path="/srv/site:/usr/bin"\n')
    assert rules(hd.check(manifest, review=reviewer(GOOD), budget=30)) == [
        ("CRITICAL", "PATH_FOLDER_WRITABLE", "file:/srv/local"), ("CRITICAL", "PATH_FOLDER_WRITABLE", "file:/srv/site")]


@pytest.mark.parametrize("line, included", [
    ("@include /etc/extra", ["/etc/extra"]),
    ("   @include extra", ["/etc/extra"]),                 # from the including file's folder
    ("#include  /etc/extra  # a note", ["/etc/extra"]),
    ('@include "/etc/sp ace"', ["/etc/sp ace"]),
    ("@include /etc/sudoers\\ local", ["/etc/sudoers local"]),   # sudo 1.9.15p5 reads the file with the space
    ("@include /etc/x\\y", ["/etc/xy"]),                        # and drops a `\` before any other character
    ("@include /etc/host-%h", ["/etc/host-web1"]),
    ("@includedir /etc/more", ["/etc/more/a"]),           # not a.bak, nor b~
    ("   #include /etc/extra", []),                       # indented, a comment
    ("#includex /etc/extra", []),
    ("@INCLUDE /etc/extra", []),
])
def test_sudoers_includes_are_found_as_sudo_finds_them(tmp_path, line, included):
    """Each case as sudo 1.9.15's `cvtsudoers -f sudoers` reads it."""
    (tmp_path / "etc/more").mkdir(parents=True)
    for name in ("a", "a.bak", "b~"):
        (tmp_path / "etc/more" / name).write_text("")
    (tmp_path / "etc/hostname").write_text("web1.example.org\n")
    files = {"/etc/sudoers": line + "\n"}
    assert hd._sudoers_files(str(tmp_path), lambda path: files.get(path, "")) == ["/etc/sudoers", *included]


def test_every_file_sudoers_includes_is_read_however_many(tmp_path):
    # cvtsudoers 1.9.15p5 reads a sudoers with 260 includes to the last; each file is still read once.
    files = {"/etc/sudoers": "".join(f"@include /etc/part{n}\n" for n in range(300)) + "@include /etc/sudoers\n"}
    found = hd._sudoers_files(str(tmp_path), lambda path: files.get(path, ""))
    assert found == ["/etc/sudoers", *(f"/etc/part{n}" for n in range(300))]


@pytest.mark.parametrize("text, paths", [
    ('Defaults env_reset, secure_path="/tmp/a:/usr/bin"\n', ["/tmp/a:/usr/bin"]),
    ("Defaults\tsecure_path = /tmp/b:/usr/bin, mail_badpass\n", ["/tmp/b:/usr/bin"]),
    ('Defaults:%admin secure_path="/tmp/c"\nDefaults>root secure_path="/tmp/d"\n', ["/tmp/c", "/tmp/d"]),
    ('Defaults env_reset,\\\n  secure_path="/tmp/e"\n', ["/tmp/e"]),
    ('Defaults env_reset # , secure_path="/tmp/f"\n#Defaults secure_path="/tmp/g"\n', []),
    ('Defaults secure_path="/tmp/h#x:/usr/bin" # note\n', ["/tmp/h#x:/usr/bin"]),
    ("Defaults secure_path=/tmp/i\\,x:/usr/bin\n", ["/tmp/i,x:/usr/bin"]),
    ('Defaults env_keep += "A B", !lecture, secure_path="/tmp/j"\n', ["/tmp/j"]),
    # Run as another account only: sudo applies it to `sudo -u nobody`, not to root (sudo 1.9.15p5's `sudo env`).
    ('Defaults>nobody secure_path="/tmp/k"\nDefaults>nobody, www-data secure_path="/tmp/l"\n'
     'Defaults>#65534 secure_path="/tmp/m"\n', []),
    # These can be root, and sudo applies them to root.
    ('Defaults>#0 secure_path="/tmp/n"\nDefaults>nobody, root secure_path="/tmp/o"\n'
     'Defaults>%wheel secure_path="/tmp/p"\nDefaults>ADMINS secure_path="/tmp/q"\nDefaults>ALL secure_path="/tmp/r"\n',
     ["/tmp/n", "/tmp/o", "/tmp/p", "/tmp/q", "/tmp/r"]),
    ('Defaults:nobody secure_path="/tmp/s"\n', ["/tmp/s"]),                       # nobody running sudo, as root
])
def test_secure_path_is_read_wherever_a_defaults_line_sets_it(text, paths):
    """Each case as sudo 1.9.15's `cvtsudoers -f json` reads it."""
    assert hd._secure_paths(text) == paths


def test_a_folder_above_a_search_path_folder_counts(root, tmp_path):
    manifest = tmp_path / "hardening.json"
    hd.baseline(manifest, root=str(root), review=reviewer(GOOD), budget=30)
    os.chmod(root / "opt", 0o777)                               # whoever can rename /opt/tools can swap it
    assert rules(hd.check(manifest, review=reviewer(GOOD), budget=30)) == [
        ("CRITICAL", "PATH_FOLDER_WRITABLE", "file:/opt")]


@pytest.mark.parametrize("text, paths", [
    ("PATH='/tmp/a:/usr/bin'\n", ["/tmp/a:/usr/bin"]),
    ("export PATH=/tmp/b:/usr/bin\nexport  PATH=/tmp/x\n", ["/tmp/b:/usr/bin"]),
    ('PATH="/tmp/c#x:/usr/bin"\nPATH=/usr/bin:/tmp/d # note\n', ["/tmp/c", "/usr/bin:/tmp/d "]),
    ("PATH = /tmp/e\n#PATH=/tmp/f\nPATHX=/tmp/g\n", []),
    ("\tPATH=/tmp/h:\\\n/usr/bin\n", ["/tmp/h:/usr/bin"]),
    ('PATH="/tmp/i"/x"\nPATH=/tmp/j:"/usr/bin"\n', ['/tmp/i"/x', '/tmp/j:"/usr/bin"']),
    ("# comment \\\nPATH=/srv/env\n", ["/srv/env"]),              # a comment line is not continued
    ("PATH=/a \\\n# c\n/b\n", ["/a /b"]),                       # nor does it end a continued line
    ("PATH=/a:\\\n\n  /b\n", ["/a:  /b"]),                       # nor does a blank one
    ("PATH=/a # x \\\nPATH=/b\n", ["/a ", "/b"]),                 # a `#` ends the line, `\` and all
    ("PATH=/a:\\  \n/b\n", ["/a:/b"]),
    ("PATH=/a\nPATH=/b:\\", ["/a"]),                             # the file ends inside a continued line
    ("PATH=/a\x00x\nPATH=/b\n", []),                              # a NUL before the last line stops it
    ("PATH=/a\nPATH=/b\x00x", ["/a", "/b"]),
])
def test_etc_environment_is_read_as_pam_env_reads_it(text, paths):
    """Each case as pam_env 1.5.3 sets PATH from it (run through libpam with an `envfile`; it keeps the last)."""
    assert hd._pam_env_paths(text) == paths


@pytest.mark.parametrize("text", [
    b"PATH=/usr/local/bin:/usr/bin\r:/srv/env\n",            # pam_env keeps a \r inside the value
    b"LANG=C \\\r\nPATH=/usr/bin:/srv/env\n",                # and a `\` before a \r does not go on
])
def test_a_carriage_return_in_etc_environment_does_not_end_the_line(root, tmp_path, text):
    manifest = tmp_path / "hardening.json"
    hd.baseline(manifest, root=str(root), review=reviewer(GOOD), budget=30)
    (root / "srv/env").mkdir(parents=True)
    os.chmod(root / "srv/env", 0o777)
    (root / "etc/environment").write_bytes(text)
    assert rules(hd.check(manifest, review=reviewer(GOOD), budget=30)) == [
        ("CRITICAL", "PATH_FOLDER_WRITABLE", "file:/srv/env")]


def test_a_path_etc_environment_exports_in_single_quotes_counts(root, tmp_path):
    manifest = tmp_path / "hardening.json"
    hd.baseline(manifest, root=str(root), review=reviewer(GOOD), budget=30)
    (root / "srv/env").mkdir(parents=True)
    os.chmod(root / "srv/env", 0o777)
    (root / "etc/environment").write_text("export PATH='/usr/local/bin:/usr/bin:/srv/env'\n")
    assert rules(hd.check(manifest, review=reviewer(GOOD), budget=30)) == [
        ("CRITICAL", "PATH_FOLDER_WRITABLE", "file:/srv/env")]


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


def set_acl(path, entries):
    """Write an access ACL as setfacl does: (tag, permissions, id) entries; 0xFFFFFFFF for no id."""
    raw = struct.pack("<I", 2) + b"".join(struct.pack("<HHI", *entry) for entry in sorted(entries))
    try:
        os.setxattr(path, "system.posix_acl_access", raw)
    except OSError as exc:
        pytest.skip(f"this filesystem takes no ACLs: {exc.strerror}")


ANY, USER_OBJ, USER, GROUP_OBJ, GROUP, MASK, OTHER = 0xFFFFFFFF, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20


def test_a_search_path_folder_an_acl_lets_another_account_write_is_reported(root, tmp_path):
    manifest = tmp_path / "hardening.json"
    hd.baseline(manifest, root=str(root), review=reviewer(GOOD), budget=30)
    # `setfacl -m u:UID:rwx /opt/tools`: its mode shows 775 in root's own group, yet that account can plant a program.
    other = os.getuid() + 1
    set_acl(root / "opt/tools", [(USER_OBJ, 7, ANY), (USER, 7, other), (GROUP_OBJ, 5, ANY), (MASK, 7, ANY),
                                 (OTHER, 5, ANY)])
    report = hd.check(manifest, review=reviewer(GOOD), budget=30)
    assert rules(report) == [("HIGH", "PATH_FOLDER_WRITABLE", "file:/opt/tools")]
    assert f"UID {other} (by its ACL)" in report["findings"][0]["detail"]


def test_fewer_acl_writers_or_the_same_ones_named_by_an_acl_is_not_wider(root, tmp_path, monkeypatch):
    manifest = tmp_path / "hardening.json"
    one, two, three = os.getuid() + 1, os.getuid() + 2, os.getuid() + 3
    acl = [(USER_OBJ, 7, ANY), (GROUP_OBJ, 5, ANY), (MASK, 7, ANY), (OTHER, 5, ANY)]
    set_acl(root / "opt/tools", [*acl, (USER, 7, one), (USER, 7, two)])
    hd.baseline(manifest, root=str(root), review=reviewer(GOOD), budget=30)
    hd.accept(manifest, review=reviewer(GOOD), budget=30)
    set_acl(root / "opt/tools", [*acl, (USER, 7, one)])                           # a grant taken away
    assert hd.check(manifest, review=reviewer(GOOD), budget=30)["findings"] == []
    set_acl(root / "opt/tools", [*acl, (USER, 7, one), (USER, 7, three)])         # another account let in
    report = hd.check(manifest, review=reviewer(GOOD), budget=30)
    assert rules(report) == [("HIGH", "PATH_FOLDER_WRITABLE", "file:/opt/tools")]
    assert f"UID {three} (by its ACL)" in report["findings"][0]["detail"]
    # A folder another group can write, recorded without an ACL; a read-only entry for one account adds an ACL,
    # and the same group can write through it.
    monkeypatch.setattr(hd, "TRUSTED_GID", os.getgid() + 1)
    os.removexattr(root / "opt/tools", "system.posix_acl_access")
    os.chmod(root / "opt/tools", 0o775)
    hd.accept(manifest, review=reviewer(GOOD), budget=30)
    set_acl(root / "opt/tools", [(USER_OBJ, 7, ANY), (USER, 5, one), (GROUP_OBJ, 7, ANY), (MASK, 7, ANY),
                                 (OTHER, 5, ANY)])
    assert hd.check(manifest, review=reviewer(GOOD), budget=30)["findings"] == []


def test_with_an_acl_its_group_bits_are_the_mask_not_the_group_s(root, tmp_path, monkeypatch):
    # The folder's group is another one here. An ACL entry for root itself widens the mask, the group bits, to
    # rwx; the group's own entry still lets it only read, so no other account can write.
    monkeypatch.setattr(hd, "TRUSTED_GID", os.getgid() + 1)
    manifest = tmp_path / "hardening.json"
    hd.baseline(manifest, root=str(root), review=reviewer(GOOD), budget=30)
    set_acl(root / "opt/tools", [(USER_OBJ, 7, ANY), (USER, 7, os.getuid()), (GROUP_OBJ, 5, ANY), (MASK, 7, ANY),
                                 (OTHER, 5, ANY)])
    assert os.stat(root / "opt/tools").st_mode & 0o020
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


def test_the_path_anacron_runs_the_daily_jobs_with_counts(root, tmp_path):
    """anacron 2.3 runs the jobs after `PATH=` with the value as written (run with `-t` on a scratch table)."""
    manifest = tmp_path / "hardening.json"
    hd.baseline(manifest, root=str(root), review=reviewer(GOOD), budget=30)
    (root / "srv/daily").mkdir(parents=True)
    os.chmod(root / "srv/daily", 0o777)
    (root / "etc/anacrontab").write_text("SHELL=/bin/sh\n# PATH=/srv/old\nPATH=/usr/bin:/srv/daily\n"
                                          "1\t5\tcron.daily\trun-parts --report /etc/cron.daily\n")
    assert rules(hd.check(manifest, review=reviewer(GOOD), budget=30)) == [
        ("CRITICAL", "PATH_FOLDER_WRITABLE", "file:/srv/daily")]
    assert ("/etc/anacrontab PATH", " /x") in hd._cron_paths(str(root), lambda name: "PATH = /x\n" * (
        name == "/etc/anacrontab"))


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


def test_mount_points_are_read_back_from_the_kernel_s_escapes(root, monkeypatch):
    """The kernel writes a space, a tab, a newline and a backslash in a mount point as \\040, \\011, \\012 and \\134.
    Only the space was read back: a FUSE mount at a name with a tab was walked as if local, with no gap, and a
    kernel view there was walked too."""
    (root / "proc/self").mkdir(parents=True, exist_ok=True)
    (root / "proc/self/mountinfo").write_text(
        "1 0 0:50 / / rw - overlay overlay rw\n"
        "2 1 0:51 / /mnt/sp\\040ace rw - fuse.sshfs host:/ rw\n"
        "3 1 0:52 / /mnt/ta\\011b rw - fuse.sshfs host:/ rw\n"
        "4 1 0:53 / /mnt/new\\012line rw - nfs4 server:/export rw\n"
        "5 1 0:54 / /mnt/back\\134slash rw - fuse.sshfs host:/ rw\n"
        "6 1 0:55 / /mnt/back\\134040 rw - fuse.sshfs host:/ rw\n"
        "7 1 0:6 / /mnt/cg\\011roups rw - cgroup2 cgroup2 rw\n")
    names = ("sp ace", "ta\tb", "new\nline", "back\\slash", "back\\040", "cg\troups")
    for name in names:
        (root / "mnt" / name).mkdir(parents=True)
        (root / "mnt" / name / "inside").write_text("")
    walked = []
    real_scandir = hd.os.scandir
    monkeypatch.setattr(hd.os, "scandir", lambda folder: walked.append(str(folder)) or real_scandir(folder))
    _caps, gaps = hd.file_capabilities(str(root), budget=30)
    assert [folder for folder in walked if "/mnt/" in folder] == [], "each is pruned, none walked"
    assert gaps == ["5 network or FUSE mounts were not searched for file capabilities: "
                    "/mnt/back\\040, /mnt/back\\slash, /mnt/new\nline, /mnt/sp ace, /mnt/ta\tb"]


@pytest.mark.parametrize("odd", ["\r", "\x0b", "\x0c", "\x1c", "\x1d", "\x1e", "\x85", "\u2028", "\u2029"])
def test_mountinfo_lines_end_only_at_a_line_feed(root, monkeypatch, odd):
    """The kernel escapes only a space, a tab, a newline and a backslash: any other character in a mount point or a
    bind mount's root is written as it is, and ends no line. A mount there was lost, so it was walked as if local."""
    (root / "proc/self").mkdir(parents=True, exist_ok=True)
    (root / "proc/self/mountinfo").write_bytes((
        "1 0 0:50 / / rw - overlay overlay rw\n"
        f"2 1 0:51 / /mnt/fuse{odd}x rw - fuse.sshfs host:/ rw\n"
        f"3 1 0:52 /export{odd}y /mnt/nfs rw - nfs4 server:/export{odd}y rw\n"
        f"4 1 0:6 / /mnt/cg{odd}roups rw - cgroup2 cgroup2 rw\n").encode())
    for name in (f"fuse{odd}x", "nfs", f"cg{odd}roups"):
        (root / "mnt" / name).mkdir(parents=True)
        (root / "mnt" / name / "inside").write_text("")
    walked = []
    real_scandir = hd.os.scandir
    monkeypatch.setattr(hd.os, "scandir", lambda folder: walked.append(str(folder)) or real_scandir(folder))
    _caps, gaps = hd.file_capabilities(str(root), budget=30)
    assert [folder for folder in walked if "/mnt/" in folder] == [], "each is pruned, none walked"
    assert gaps == [f"2 network or FUSE mounts were not searched for file capabilities: /mnt/fuse{odd}x, /mnt/nfs"]


def test_update_evidence_gap_and_method_change_are_not_confirmed_weakening():
    def state(status, method=None):
        row = dict(state=status, title='Automatic security updates', observed=status)
        if method:
            row['assessment_method'] = method
        return dict(checks={'auto_updates': row}, capabilities={}, folders={}, programs={}, relative={})

    old = state('pass')
    new = state('review', 'apt-static-operational-v2')
    assert [f['rule_id'] for f in hd.compare(old, new)] == ['HARDENING_EVIDENCE_GAP']
    assert [f['rule_id'] for f in hd.compare(new, state('unknown', 'apt-static-operational-v2'))] == [
        'HARDENING_EVIDENCE_GAP']
    assert [f['rule_id'] for f in hd.compare(new, state('fail', 'apt-static-operational-v2'))] == [
        'HARDENING_WEAKENED']


@pytest.mark.parametrize("part, named", [
    ("checks", "the settings checks"), ("capabilities", "file capabilities"), ("folders", "writable folders"),
    ("programs", "writable programs"), ("relative", "relative search path entries")])
def test_a_baseline_without_a_part_says_which_and_compares_nothing(root, tmp_path, part, named, capsys):
    """Read as empty, a missing part would report all it held as new, or pass over what it lost."""
    manifest = tmp_path / "hardening.json"
    hd.baseline(manifest, root=str(root), review=reviewer(GOOD))
    stored = json.loads(manifest.read_text())
    del stored[part]
    manifest.write_text(json.dumps(stored))
    before = manifest.read_bytes()
    for action in (hd.check, hd.accept):
        with pytest.raises(hd.HardeningError) as said:
            action(manifest, root=str(root), review=reviewer(GOOD))
        assert f"{manifest} is incomplete. Missing: {named}. Nothing was compared." in str(said.value)
        assert "megalodon hardening baseline --replace" in str(said.value)
    assert manifest.read_bytes() == before
    # The command says the same in one line, and what it recommends works.
    with pytest.raises(SystemExit) as done:
        cli.main(["hardening", "check", "--manifest", str(manifest)])
    assert done.value.code == 2 and named in capsys.readouterr().err
    hd.baseline(manifest, replace=True, root=str(root), review=reviewer(GOOD))
    assert hd.check(manifest, root=str(root), review=reviewer(GOOD))["findings"] == []


def test_a_baseline_check_without_its_reading_is_incomplete(root, tmp_path):
    manifest = tmp_path / "hardening.json"
    hd.baseline(manifest, root=str(root), review=reviewer(GOOD))
    stored = json.loads(manifest.read_text())
    del stored["checks"]["ptrace_scope"]["observed"]
    manifest.write_text(json.dumps(stored))
    with pytest.raises(hd.HardeningError, match="Missing: what a check read"):
        hd.check(manifest, root=str(root), review=reviewer(dict(GOOD, ptrace_scope=("fail", "0"))))
