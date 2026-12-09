"""Bounded, passive Ubuntu automatic-update evidence.

Only fixed paths under the supplied root are inspected. No commands, service
manager calls, log contents, package operations, network, or writes.
"""
from datetime import datetime, timezone
import os
from pathlib import Path
import stat

METHOD = 'apt-static-operational-v2'
TIMER = 'apt-daily-upgrade.timer'
UNIT_DIRS = ('etc/systemd/system', 'run/systemd/system', 'usr/lib/systemd/system', 'lib/systemd/system')


def _metadata(root, relative):
    """Inspect a fixed path without following symlink components."""
    fd = None
    try:
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, 'O_CLOEXEC', 0)
        fd = os.open(root, flags)
        parts = Path(relative).parts
        for part in parts[:-1]:
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        info = os.stat(parts[-1], dir_fd=fd, follow_symlinks=False)
        if stat.S_ISLNK(info.st_mode):
            return 'symlink', os.readlink(parts[-1], dir_fd=fd)
        if not stat.S_ISREG(info.st_mode):
            return 'unknown', None
        return 'file', info
    except FileNotFoundError:
        return 'absent', None
    except (OSError, ValueError):
        return 'unknown', None
    finally:
        if fd is not None:
            os.close(fd)


def _timestamp(root, relative):
    state, info = _metadata(root, relative)
    if state != 'file':
        return 'not observed'
    try:
        return datetime.fromtimestamp(info.st_mtime, timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
    except (ValueError, OSError, OverflowError):
        return 'not observed'


def operational_evidence(root):
    """Static artifacts only; these never establish runtime scheduling or success."""
    timer = 'not observed'
    for directory in UNIT_DIRS:
        kind, value = _metadata(root, directory + '/' + TIMER)
        if kind == 'absent':
            continue
        # systemd masks a unit two ways: a link to /dev/null (`systemctl mask`) or a file with nothing in it.
        if (kind == 'symlink' and value == '/dev/null') or (kind == 'file' and value.st_size == 0):
            timer = 'static mask observed'
        elif kind == 'file':
            timer = 'static unit file observed'
        else:
            timer = 'static unit resolution incomplete'
        break
    return {
        'method': METHOD,
        'timer_artifact': timer,
        'scheduler': 'unverified',
        'upgrade_stamp_mtime': _timestamp(root, 'var/lib/apt/periodic/upgrade-stamp'),
        'index_stamp_mtime': _timestamp(root, 'var/lib/apt/periodic/update-success-stamp'),
        'log_mtime': _timestamp(root, 'var/log/unattended-upgrades/unattended-upgrades.log'),
        'execution': 'unverified',
        'security_coverage': 'unverified',
        'patch_currentness': 'unverified',
    }
