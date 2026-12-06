"""A baseline changed by hand or by someone else is refused as one, not with a traceback in the middle of a check.

Each loader is given a baseline with the right schema in which one part has the wrong type, as the comparison
would read it, and must refuse it with its own error. The same baseline undamaged still loads.
"""
from __future__ import annotations

import copy
import json
import os

import pytest

from megalodon import boot_integrity as bi
from megalodon import hardening_drift as hd
from megalodon import listener_watch as lw
from megalodon import log_integrity as li

LOG = dict(kind="file", device=65024, inode=8763, size=62224, uid=0, mode="0o644", head="5b61", head_bytes=4096,
           piece_bytes=1048576, pieces=["7c98"])
LISTENER = dict(protocol="tcp", port=22, scope="all", addresses=["0.0.0.0:22"], addresses_complete=True,
                owners_known=True, programs=[dict(path="/usr/sbin/sshd", kind="service")])

CASES = {
    "boot": (bi, bi.BootError,
             dict(schema=bi.SCHEMA, files={"/boot/vmlinuz": dict(sha256="ab", mtime=1.0)}, root="/",
                  kernel=dict(cmdline="quiet", lockdown="none"), esp=[], weakening={"/etc/default/grub": []}, gaps=[]),
             [(("kernel",), "x"), (("kernel",), None), (("root",), 7), (("kernel", "cmdline"), 7),
              (("files", "/boot/vmlinuz"), "x"), (("weakening", "/etc/default/grub"), None)]),
    "hardening": (hd, hd.HardeningError,
                  dict(schema=hd.SCHEMA, root="/", checks={"aslr": dict(state="pass", observed="2", title="ASLR")},
                       capabilities={"/usr/bin/ping": dict(caps=["NET_RAW"], effective=True)}, folders={},
                       programs={}, relative={}),
                  [(("capabilities",), "x"), (("capabilities",), None), (("root",), None), (("checks", "aslr"), "x"),
                   (("checks", "aslr"), 7), (("capabilities", "/usr/bin/ping"), None),
                   (("capabilities", "/usr/bin/ping", "caps"), 7)]),
    "logwatch": (li, li.LogIntegrityError,
                 dict(schema=li.SCHEMA, logs={"/var/log/auth.log": LOG}, journals={}, gaps=[]),
                 [(("logs",), None), (("logs",), "x"), (("journals",), 7), (("logs", "/var/log/auth.log"), "x"),
                  (("logs", "/var/log/auth.log", "size"), None), (("logs", "/var/log/auth.log", "mode"), "rw-")]),
    "listeners": (lw, lw.ListenerError,
                  dict(schema=lw.SCHEMA, listeners={"tcp:22": LISTENER}),
                  [(("listeners", "tcp:22"), "x"), (("listeners", "tcp:22"), {}),
                   (("listeners", "tcp:22", "addresses"), "x"),
                   (("listeners", "tcp:22", "addresses"), ["not-an-address:22"]),
                   (("listeners", "tcp:22", "programs"), None), (("listeners", "tcp:22", "scope"), "everywhere")]),
}


def damaged(good, where, value):
    """good with the part at the keys `where` set to value."""
    bad = copy.deepcopy(good)
    target = bad
    for key in where[:-1]:
        target = target[key]
    target[where[-1]] = value
    return bad


def write(path, value):
    path.write_text(json.dumps(value))
    os.chmod(path, 0o600)
    return path


@pytest.mark.parametrize("name", sorted(CASES))
def test_a_damaged_baseline_is_refused_as_one(name, tmp_path):
    module, error, good, damages = CASES[name]
    assert module._read(write(tmp_path / "good.json", good)) == good
    for where, value in damages:
        with pytest.raises(error, match="unsupported format"):
            module._read(write(tmp_path / "bad.json", damaged(good, where, value)))

