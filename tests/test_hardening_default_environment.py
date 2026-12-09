"""systemd's DefaultEnvironment=, which every service gets, read as systemd 255's manager reads system.conf."""
from __future__ import annotations

import os

import pytest

from megalodon import hardening_drift as hd
from test_hardening_drift import GOOD, reviewer, root, rules  # noqa: F401
from test_hardening_paths import place

M = "[Manager]\nDefaultEnvironment="


def default_paths(base):
    return [(where, value) for where, value in hd._paths(str(base)) if "DefaultEnvironment" in where]


@pytest.mark.parametrize("text, path", [
    # Lines are put together as in a unit file: a continued line, past a comment line, and one the file ends in.
    (M + "LANG=C \\\n  PATH=/srv/w\n", "/srv/w"),
    (M + "LANG=C \\\n# a note\n  PATH=/srv/w\n", "/srv/w"),
    (M + "PATH=/srv/w \\", "/srv/w"),
    (M + "PATH=/srv/w\0X=1\n", "/srv/w"),                              # a NUL ends a line
    ("[Manager]\rDefaultEnvironment=PATH=/srv/w\r", "/srv/w"),
    ("  [Manager]  \n\tDefaultEnvironment\t=\tPATH=/srv/w\n", "/srv/w"),
    # Only [Manager] counts, and only after its header.
    ("[Unit]\nDefaultEnvironment=PATH=/srv/w\n", None),
    ("DefaultEnvironment=PATH=/srv/w\n", None),
    ("[Manager]\n[Other]\nDefaultEnvironment=PATH=/srv/w\n", None),
    ("[manager]\nDefaultEnvironment=PATH=/srv/w\n", None),
    (M + "PATH=/srv/w\n[Other]\nDefaultEnvironment=\n", "/srv/w"),
    # An empty assignment empties the list, and a later PATH replaces an earlier one.
    (M + "PATH=/srv/w\nDefaultEnvironment=\n", None),
    (M + "PATH=/usr/bin\nDefaultEnvironment=\nDefaultEnvironment=PATH=/srv/w\n", "/srv/w"),
    (M + "PATH=/srv/w\nDefaultEnvironment=PATH=/usr/bin\n", "/usr/bin"),
    (M + "PATH=/srv/w PATH=/usr/bin\n", "/usr/bin"),
    # A form feed or vertical tab is no line end or blank to systemd: the setting is not DefaultEnvironment.
    ("[Manager]\nX=1\fDefaultEnvironment=PATH=/srv/w\n", None),
    ("[Manager]\n\vDefaultEnvironment=PATH=/srv/w\n", None),
    # A section header without its `]` stops the reading there.
    (M + "PATH=/srv/w\n[Bad # x\nDefaultEnvironment=PATH=/usr/bin\n", "/srv/w"),
    ("[Bad\n[Manager]\nDefaultEnvironment=PATH=/srv/w\n", None),
])
def test_system_conf_is_read_as_systemd_reads_it(root, text, path):  # noqa: F811
    place(root, "/etc/systemd/system.conf", text)
    assert [value for _where, value in default_paths(root)] == ([path] if path else [])


@pytest.mark.parametrize("files, found", [
    ({"/etc/systemd/system.conf": M + "PATH=/usr/bin\n",
      "/usr/lib/systemd/system.conf.d/50-a.conf": M + "PATH=/srv/w\n"},
     ("/usr/lib/systemd/system.conf.d/50-a.conf DefaultEnvironment", "/srv/w")),
    ({"/etc/systemd/system.conf": M + "PATH=/usr/bin\n",
      "/usr/lib/systemd/system.conf.d/50-a.conf": M + "PATH=/srv/w\n",
      "/etc/systemd/system.conf.d/50-a.conf": M + "PATH=/usr/sbin\n"},
     ("/etc/systemd/system.conf.d/50-a.conf DefaultEnvironment", "/usr/sbin")),
    ({"/etc/systemd/system.conf.d/10-a.conf": M + "PATH=/usr/bin\n",
      "/run/systemd/system.conf.d/20-b.conf": M + "PATH=/srv/w\n",
      "/usr/local/lib/systemd/system.conf.d/30-c.conf": M + "LANG=C\n"},
     ("/run/systemd/system.conf.d/20-b.conf DefaultEnvironment", "/srv/w")),
    ({"/etc/systemd/system.conf": M + "PATH=/srv/w\n",
      "/run/systemd/system.conf.d/10-reset.conf": M + "\n"}, None),
    ({"/etc/systemd/system.conf": M + "PATH=/usr/bin\n",
      "/run/systemd/system.conf.d/20-bad.conf": "[Bad\n",
      "/etc/systemd/system.conf.d/50-a.conf": M + "PATH=/srv/w\n"},
     ("/etc/systemd/system.conf DefaultEnvironment", "/usr/bin")),
    ({"/run/systemd/system.conf": M + "PATH=/srv/w\n", "/usr/lib/systemd/system.conf": M + "PATH=/srv/w\n",
      "/etc/systemd/system.conf.d/50-a.conf.bak": M + "PATH=/srv/w\n"}, None),
])
def test_system_conf_drop_ins_are_read_where_and_in_the_order_systemd_reads_them(root, files, found):  # noqa: F811
    """/etc/systemd/system.conf, then the .conf drop-ins of /etc, /run, /usr/local/lib and /usr/lib in name order; one in
    /etc hides one of the same name further on. A bad section header stops the reading, later files too."""
    for path, text in files.items():
        place(root, path, text)
    assert default_paths(root) == ([found] if found else [])


def test_a_writable_folder_on_a_continued_default_environment_line_is_reported(root, tmp_path):  # noqa: F811
    manifest = tmp_path / "hardening.json"
    place(root, "/etc/systemd/system.conf", M + "LANG=C.UTF-8 \\\n    PATH=/usr/bin:/srv/everyone\n")
    (root / "srv/everyone").mkdir(parents=True)
    hd.baseline(manifest, root=str(root), review=reviewer(GOOD), budget=30)
    os.chmod(root / "srv/everyone", 0o777)
    assert rules(hd.check(manifest, review=reviewer(GOOD), budget=30)) == [
        ("CRITICAL", "PATH_FOLDER_WRITABLE", "file:/srv/everyone")]
