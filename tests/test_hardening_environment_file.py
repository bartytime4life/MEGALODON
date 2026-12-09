"""An EnvironmentFile='s PATH as systemd reads it, when the hardening drift check reads services' PATH."""
from __future__ import annotations

from megalodon import hardening_drift as hd
from test_hardening_drift import root  # noqa: F401
from test_hardening_paths import place


def test_an_environment_file_is_read_as_systemd_reads_it(root):  # noqa: F811
    """Each file below was read by systemd 255's own env-file parser too; its PATH is the one given here."""
    files = {
        "continued": ("PATH=\\\n/srv/continued:/usr/bin\n", "/srv/continued:/usr/bin"),
        "quoted": ("PATH='/srv/quoted':/usr/bin\n", "/srv/quoted:/usr/bin"),
        "parts": ('PATH="/srv/parts":"/usr/bin"\n', '/srv/parts:"/usr/bin"'),     # a quote after a plain part is plain
        "escaped": ("PATH=/srv/\\escaped:/usr/bin\n", "/srv/escaped:/usr/bin"),
        "double": ('PATH="/srv/dq\\w:/usr/bin"\n', "/srv/dq\\w:/usr/bin"),
        "spaced": ("  PATH = /srv/spaced:/usr/bin  \n", "/srv/spaced:/usr/bin"),
        "comments": (";PATH=/srv/semi\n# PATH=/srv/hash\nPATH=/srv/last\n", "/srv/last"),
        "exported": ("export PATH=/srv/exported\n", None),
    }
    for name, (text, _path) in files.items():
        place(root, f"/etc/default/{name}", text)
        place(root, f"/lib/systemd/system/{name}.service", f"[Service]\nEnvironmentFile=/etc/default/{name}\n")
    found = {where.split(".service: ")[0]: path for where, path in hd._paths(str(root)) if ".service: " in where}
    assert found == {name: path for name, (_text, path) in files.items() if path}, \
        "the PATH systemd sets, and none from `export PATH=`, which names no PATH"
