"""Landlock read limits for a process that parses untrusted files, once their bytes are in memory.

The Stage 0 seccomp filter (``stage0_confinement``) stops a process from writing files, reaching the network and
starting programs. It does not stop reads. A parser exploited by a crafted export or capture could still open
``~/.ssh`` and print it. Landlock, a Linux security module any process may use on itself, closes that: after
``restrict()``, this process and anything it starts can open files only beneath Python's own installation, this
package and the system's shared libraries, and only to read them. Files already open (the input that was read,
standard output) are unaffected.

The idea follows ARTEX's worker filesystem policy (its #1395, #1396, #1398): a fixed policy in code, applied before
untrusted input is processed, with the kernel's Landlock version and the outcome reported rather than assumed. No
ARTEX code is used. Linux 5.13 or later; elsewhere, or where the kernel has Landlock off, it reports itself
unavailable and changes nothing. Like the seccomp filter it cannot be lifted: call it only in a process that exits
when its one command is done.
"""
from __future__ import annotations

import ctypes
import os
import sys
import sysconfig

MECHANISM = 'landlock'
_CREATE_RULESET, _ADD_RULE, _RESTRICT_SELF = 444, 445, 446    # the same numbers on every architecture
_VERSION = 1 << 0
_RULE_PATH_BENEATH = 1
_PR_SET_NO_NEW_PRIVS = 38
_EXECUTE, _WRITE_FILE, _READ_FILE, _READ_DIR = 1 << 0, 1 << 1, 1 << 2, 1 << 3
# Every filesystem right each Landlock version can deny: version 1 knows 13, 2 adds refer, 3 truncate, 5 ioctl on
# devices. Handled and not granted is denied.
_HANDLED = {1: (1 << 13) - 1, 2: (1 << 14) - 1, 3: (1 << 15) - 1, 4: (1 << 15) - 1}
_HANDLED_LATEST = (1 << 16) - 1
_SYSTEM_LIBRARIES = ('/usr/lib', '/usr/lib64', '/lib', '/lib64', '/usr/share/zoneinfo')
_DEVICES = ('/dev/null', '/dev/urandom')


class _PathBeneath(ctypes.Structure):
    _pack_ = 1
    _fields_ = [('allowed_access', ctypes.c_uint64), ('parent_fd', ctypes.c_int32)]


def _libc():
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    libc.prctl.restype = ctypes.c_int
    return libc


def abi() -> int:
    """The kernel's Landlock version, or 0 where there is none (not Linux, too old, or turned off)."""
    if not sys.platform.startswith('linux'):
        return 0
    try:
        version = _libc().syscall(_CREATE_RULESET, None, ctypes.c_size_t(0), ctypes.c_uint32(_VERSION))
    except (OSError, AttributeError):
        return 0
    return int(version) if version > 0 else 0


def _too_wide(root: str) -> bool:
    """A root that would hold the user's own files: the filesystem's, the home folder, or one above it."""
    home = os.path.realpath(os.path.expanduser('~'))
    return root == '/' or home == root or home.startswith(root.rstrip('/') + '/')


def readable_roots() -> list[str]:
    """Where reads stay allowed: Python's installation, its site-packages, this package, the shared libraries.

    Never the import path as such: it holds the folder Python was started from (`python -m` from the home folder
    puts the home folder there), so it is not an installation location."""
    import site
    roots = {sys.prefix, sys.base_prefix, sys.exec_prefix, os.path.dirname(os.path.abspath(__file__))}
    roots.update(path for path in sysconfig.get_paths().values())
    roots.update(site.getsitepackages() if hasattr(site, 'getsitepackages') else ())
    if site.ENABLE_USER_SITE:
        roots.add(site.getusersitepackages())
    roots.update(_SYSTEM_LIBRARIES)
    kept = sorted({os.path.realpath(root) for root in roots if root and os.path.isdir(root)})
    kept = [root for root in kept if not _too_wide(root)]
    # A root inside another kept root adds nothing.
    return [root for root in kept if not any(root != other and root.startswith(other.rstrip('/') + '/')
                                             for other in kept)]


def restrict() -> dict:
    """Allow this process only reads beneath `readable_roots()` (and of /dev/null, /dev/urandom), for good.

    {'mechanism', 'state', 'abi'[, 'readable']}: 'applied' once the kernel took the policy, 'unavailable' where there
    is no Landlock, 'failed' where a step was refused (then nothing was restricted)."""
    version = abi()
    if not version:
        return dict(mechanism=MECHANISM, state='unavailable', abi=0)
    libc = _libc()
    handled = _HANDLED.get(version, _HANDLED_LATEST)
    attr = ctypes.c_uint64(handled)        # only the first field: a kernel accepts an older, shorter ruleset
    ruleset = libc.syscall(_CREATE_RULESET, ctypes.byref(attr), ctypes.c_size_t(8), ctypes.c_uint32(0))
    if ruleset < 0:
        return dict(mechanism=MECHANISM, state='failed', abi=version)
    roots = readable_roots()
    try:
        for path, rights in [(root, _READ_FILE | _READ_DIR | _EXECUTE) for root in roots] + \
                            [(device, _READ_FILE | _WRITE_FILE) for device in _DEVICES if os.path.exists(device)]:
            try:
                fd = os.open(path, os.O_PATH | os.O_CLOEXEC)
            except OSError:
                continue
            try:
                rule = _PathBeneath(rights & handled, fd)
                if libc.syscall(_ADD_RULE, ctypes.c_int(ruleset), ctypes.c_int(_RULE_PATH_BENEATH),
                                ctypes.byref(rule), ctypes.c_uint32(0)) != 0:
                    return dict(mechanism=MECHANISM, state='failed', abi=version)
            finally:
                os.close(fd)
        if libc.prctl(_PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
            return dict(mechanism=MECHANISM, state='failed', abi=version)
        if libc.syscall(_RESTRICT_SELF, ctypes.c_int(ruleset), ctypes.c_uint32(0)) != 0:
            return dict(mechanism=MECHANISM, state='failed', abi=version)
    finally:
        os.close(ruleset)
    return dict(mechanism=MECHANISM, state='applied', abi=version, readable=roots)
