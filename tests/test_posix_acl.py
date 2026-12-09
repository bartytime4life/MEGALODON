"""POSIX access ACLs: the one reader every who-can-write check uses."""
from __future__ import annotations

import errno
import os
import struct

import pytest

from megalodon import posix_acl as pa

ANY = 0xFFFFFFFF


def raw(*entries, version=2):
    return struct.pack("<I", version) + b"".join(struct.pack("<HHI", *entry) for entry in entries)


ACL = ((pa.USER_OBJ, 6, ANY), (pa.USER, 6, 1000), (pa.USER, 4, 1001), (pa.GROUP_OBJ, 6, ANY), (pa.GROUP, 2, 50),
       (pa.MASK, 6, ANY), (pa.OTHER, 0, ANY))


def test_entries_are_read_as_the_kernel_keeps_them():
    assert pa.parse(raw(*ACL)) == ACL
    for damaged in (b"", b"\x02\x00\x00", raw(*ACL, version=1), raw(*ACL)[:-1]):
        with pytest.raises(ValueError):
            pa.parse(damaged)


def test_named_entries_and_the_owning_group_are_cut_to_the_mask():
    assert pa.granted(ACL, 0o2) == pa.Grants(frozenset({1000}), frozenset({50}), True)
    assert pa.granted(ACL, 0o4) == pa.Grants(frozenset({1000, 1001}), frozenset(), True)
    masked = tuple((tag, 4 if tag == pa.MASK else perm, who) for tag, perm, who in ACL)
    assert pa.granted(masked, 0o2) == pa.Grants(frozenset(), frozenset(), False)
    assert pa.mask(ACL[:5]) == 0o7, "no mask: nothing is cut"


def test_a_file_without_one_has_none_and_one_that_cannot_be_read_says_so(tmp_path, monkeypatch):
    plain = tmp_path / "plain"
    plain.write_text("")
    assert pa.read(plain) is None

    def refused(*args, **kwargs):
        raise OSError(errno.EACCES, "Permission denied")
    monkeypatch.setattr(os, "getxattr", refused)
    with pytest.raises(OSError):
        pa.read(plain)
    monkeypatch.setattr(os, "getxattr", lambda *a, **k: raw(*ACL, version=3))
    with pytest.raises(ValueError):
        pa.read(plain)
    monkeypatch.delattr(os, "getxattr")
    assert pa.read(plain) is None, "a system without extended attributes reads none"


def test_an_acl_set_on_a_file_is_read_back(tmp_path):
    path = tmp_path / "f"
    path.write_text("")
    try:
        os.setxattr(path, pa.ATTRIBUTE, raw(*ACL))
    except OSError as exc:
        if exc.errno not in (errno.ENOTSUP, errno.EOPNOTSUPP):
            raise
        pytest.skip(f"no POSIX ACLs here: {exc}")
    assert pa.granted(pa.read(path), 0o2).users == {1000}
    assert pa.read(path, follow_symlinks=False) == pa.read(path)


@pytest.mark.parametrize(("acl", "uid", "groups", "allowed"), [
    (ACL, 1000, {50}, True),                                 # its own entry
    (ACL, 1001, {50}, False),                                # its own entry, read only: its groups do not count
    (ACL, 1002, {50}, True),                                 # no entry of its own: a group entry it matches
    (ACL, 1002, {7}, True),                                  # the owning group, its entry
    (ACL, 1002, {60}, False),                                # no group: other's
    (ACL[:3] + ((pa.GROUP_OBJ, 4, ANY), (pa.MASK, 6, ANY), (pa.OTHER, 2, ANY)), 1002, {7}, False),
    (ACL[:5] + ((pa.MASK, 4, ANY), (pa.OTHER, 0, ANY)), 1000, set(), False),   # the mask cuts it
])
def test_one_account_is_judged_as_linux_does(acl, uid, groups, allowed):
    """A group entry that matches shuts the account out of other's, even where other's would let it write."""
    assert pa.allows(acl, uid, frozenset(groups), 7, 0o2) is allowed
