"""POSIX access ACLs: who besides a file's owner its ACL lets in.

Linux keeps a file's access ACL in its ``system.posix_acl_access`` attribute, as
a version word and then (tag, permissions, id) entries (linux/posix_acl_xattr.h).
Where a file has one, the group bits of its mode are the ACL's mask: every
named entry, and the owning group's, is cut to them. Its other bits are the
ACL's ``other`` entry, so a check of the mode for everyone still holds.

One reader, for every check that asks who can read or write a file.
"""
from __future__ import annotations

import errno
import os
import struct
from typing import NamedTuple

ATTRIBUTE = 'system.posix_acl_access'
VERSION = 2
USER_OBJ, USER, GROUP_OBJ, GROUP, MASK, OTHER = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20
# Where the attribute is not there, or the file system keeps no ACLs, the file has none beyond its mode.
_NONE = frozenset({errno.ENODATA, errno.ENOTSUP, errno.EOPNOTSUPP})


class Grants(NamedTuple):
    """Who an ACL gives a permission to, once cut to its mask: the accounts and groups its entries name, and whether
    the file's own group gets it."""
    users: frozenset
    groups: frozenset
    owning_group: bool


def parse(raw):
    """The entries of an access ACL as the kernel keeps it, as (tag, permissions, id). ValueError where it is not one
    this reader understands."""
    if len(raw) < 4 or (len(raw) - 4) % 8 or struct.unpack_from('<I', raw)[0] != VERSION:
        raise ValueError('not a version 2 POSIX ACL')
    return tuple(struct.unpack_from('<HHI', raw, offset) for offset in range(4, len(raw), 8))


def read(path, *, follow_symlinks=True):
    """A file's access ACL as (tag, permissions, id) entries, or None where it has none beyond its mode (or this
    system reads none). OSError where the attribute cannot be read; ValueError where it cannot be understood."""
    try:
        raw = os.getxattr(path, ATTRIBUTE, follow_symlinks=follow_symlinks)
    except AttributeError:          # no extended attributes on this system
        return None
    except OSError as exc:
        if exc.errno in _NONE:
            return None
        raise
    return parse(raw)


def mask(entries):
    """The ACL's mask: what a named entry, or the owning group's, may be given at most. All of it without one."""
    return next((perm for tag, perm, _ in entries if tag == MASK), 0o7)


def granted(entries, bit):
    """The accounts and groups the ACL's named entries give ``bit`` (0o4 read, 0o2 write, 0o1 execute), and whether
    its owning-group entry does, each cut to the mask, as Linux's posix_acl_permission does."""
    allowed = mask(entries) & bit
    return Grants(users=frozenset(ident for tag, perm, ident in entries if tag == USER and perm & allowed),
                  groups=frozenset(ident for tag, perm, ident in entries if tag == GROUP and perm & allowed),
                  owning_group=any(tag == GROUP_OBJ and perm & allowed for tag, perm, _ in entries))


def allows(entries, uid, groups, owning_gid, bit):
    """Whether an account other than the file's owner gets ``bit`` from its access ACL, in the order Linux's
    posix_acl_permission checks it: its own named entry, else every group entry it matches (any one is enough, but a
    match shuts it out of other's), else other's. A named or group entry is cut to the mask. ``groups`` are all the
    account's groups, ``owning_gid`` the file's group. Linux reads the ACL only while the mode's group bits (its
    mask) allow something: with none, the mode alone decides, which is the caller's to judge."""
    allowed = mask(entries) & bit
    named = [perm for tag, perm, ident in entries if tag == USER and ident == uid]
    if named:
        return bool(named[0] & allowed)
    matched = [perm for tag, perm, ident in entries
               if (tag == GROUP_OBJ and owning_gid in groups) or (tag == GROUP and ident in groups)]
    if matched:
        return any(perm & allowed for perm in matched)
    return any(tag == OTHER and perm & bit for tag, perm, _ in entries)
