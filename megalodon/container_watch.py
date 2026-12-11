"""Containers: the ways out of a container and onto the machine.

A container shares the host's kernel. Run privileged, given the container
runtime's socket, the host's root folder, its process table or a dangerous
capability, it is root on the machine in all but name; a process that leaves
its container for the host's own mount namespace has escaped (ATT&CK T1611,
T1610). `megalodon containers` records the running containers and the host's
container exposures, and reports what gets riskier:

* every container, found from its processes' control groups (Docker, Podman,
  containerd and Kubernetes, CRI-O, LXC, systemd-nspawn), with what it shares
  with the host: privileges, capabilities, the host's process or network
  namespace, host folders and runtime sockets mounted into it, and whether
  seccomp is off;
* processes in a container's control group that run in the host's mount
  namespace, which is how an escape looks;
* the kernel hooks container escapes overwrite (core_pattern, modprobe,
  uevent_helper and cgroup release_agent);
* the runtime API on unencrypted TCP port 2375, runtime sockets anyone can
  write to, and accounts that newly control containers: new members of
  root-equivalent groups such as docker and lxd, or of a group a runtime
  socket lets write to it (its own group, or one its POSIX ACL names), and
  accounts a socket's ACL names;
* two Docker daemons under different AppArmor confinement (one from a snap,
  one from a package), which share one profile named docker-default: one of
  them cannot stop its own containers.

Everything is read from /proc, /sys and /etc; when the Docker socket can be
read, container names and images are asked of it with read-only GET requests.
Nothing is started, stopped or changed. Run as root to see every container.
"""
from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import socket
import stat
import tempfile
import time

from . import posix_acl

SCHEMA = 'megalodon-container-watch-v1'
REPORT_SCHEMA = 'megalodon-container-report-v1'
DEFAULT_MANIFEST = '~/.config/megalodon/containers.json'
MAX_MANIFEST_BYTES = 16 * 1024 * 1024
MAX_PROCESSES = 65536
MAX_READ = 1024 * 1024
MAX_API_BYTES = 4 * 1024 * 1024
# Where Docker keeps each container's own record, per install. Two installs can run side by side (Docker from the
# distribution and from a snap), and one socket path serves only one of them: a container of the other, or of a
# daemon no longer reachable, is still named from its record.
DOCKER_RECORDS = (('var/lib/docker/containers', 'system'), ('var/snap/docker/common/var-lib-docker/containers', 'snap'))
MAX_RECORD_BYTES = 1024 * 1024
MAX_RECORDS_KEPT = 4096
RANK = ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')

# Control-group paths name the container: docker-<id>.scope, /docker/<id>, libpod-<id>.scope, kubepods/.../<id>.
_CGROUP = (
    ('docker', re.compile(r'docker-([0-9a-f]{64})\.scope|/docker/([0-9a-f]{64})')),
    ('podman', re.compile(r'libpod-(?!conmon-)([0-9a-f]{64})(?:\.scope)?')),
    ('cri-o', re.compile(r'crio-(?!conmon-)([0-9a-f]{64})\.scope')),
    ('containerd', re.compile(r'cri-containerd-([0-9a-f]{64})\.scope|/kubepods[^\n]*?/([0-9a-f]{64})')),
    ('lxc', re.compile(r'lxc\.payload\.([A-Za-z0-9_.-]{1,128})')),
    ('nspawn', re.compile(r'machine-([A-Za-z0-9_.\\-]{1,128})\.scope')),
)
# Runtime helpers that sit in the container's group but stay in the host's namespaces by design. A process is taken
# for one only when it runs one of these installed files (same file, by inode): names are the process's own to set.
RUNTIME_HELPERS = ('/usr/bin/runc', '/usr/sbin/runc', '/usr/local/bin/runc', '/usr/local/sbin/runc', '/usr/bin/crun',
                   '/usr/local/bin/crun', '/usr/bin/youki', '/usr/bin/runsc', '/usr/local/bin/runsc', '/usr/bin/conmon',
                   '/usr/libexec/podman/conmon', '/usr/local/libexec/podman/conmon', '/usr/bin/containerd-shim',
                   '/usr/bin/containerd-shim-runc-v2', '/usr/local/bin/containerd-shim-runc-v2',
                   '/usr/bin/systemd-nspawn', '/usr/bin/lxc-start', '/usr/bin/catatonit',
                   '/usr/libexec/podman/catatonit')
# runc's own init step runs from a sealed in-memory copy for a few milliseconds: anything still in the host's
# namespace this much later, with the same start time, is reported.
SETTLE_SECONDS = 1.0
CAPS = ('CHOWN', 'DAC_OVERRIDE', 'DAC_READ_SEARCH', 'FOWNER', 'FSETID', 'KILL', 'SETGID', 'SETUID', 'SETPCAP',
        'LINUX_IMMUTABLE', 'NET_BIND_SERVICE', 'NET_BROADCAST', 'NET_ADMIN', 'NET_RAW', 'IPC_LOCK', 'IPC_OWNER',
        'SYS_MODULE', 'SYS_RAWIO', 'SYS_CHROOT', 'SYS_PTRACE', 'SYS_PACCT', 'SYS_ADMIN', 'SYS_BOOT', 'SYS_NICE',
        'SYS_RESOURCE', 'SYS_TIME', 'SYS_TTY_CONFIG', 'MKNOD', 'LEASE', 'AUDIT_WRITE', 'AUDIT_CONTROL', 'SETFCAP',
        'MAC_OVERRIDE', 'MAC_ADMIN', 'SYSLOG', 'WAKE_ALARM', 'BLOCK_SUSPEND', 'AUDIT_READ', 'PERFMON', 'BPF',
        'CHECKPOINT_RESTORE')
# Each of these alone is a known way from a container to the host.
DANGEROUS_CAPS = ('DAC_READ_SEARCH', 'SYS_MODULE', 'SYS_RAWIO', 'SYS_PTRACE', 'SYS_ADMIN', 'MAC_ADMIN', 'MAC_OVERRIDE',
                  'BPF')
SOCKETS = frozenset({'docker.sock', 'containerd.sock', 'podman.sock', 'crio.sock', 'cri-dockerd.sock',
                     'dockershim.sock'})
# Host folders that hand over the machine when mounted into a container.
HOST_FOLDERS = frozenset({'/', '/etc', '/root', '/home', '/boot', '/usr', '/bin', '/sbin', '/lib', '/var', '/run',
                          '/var/run', '/proc', '/dev', '/var/lib/docker', '/var/lib/containerd', '/var/lib/kubelet',
                          '/run/containerd', '/run/docker', '/run/podman'})
HOST_PREFIXES = ('/root/', '/boot/', '/etc/shadow', '/etc/sudoers', '/etc/ssh', '/etc/cron', '/etc/systemd',
                 '/etc/pam.d', '/etc/ld.so.preload', '/etc/passwd', '/etc/group')
SYSTEM_DIRS = ('/usr/', '/bin/', '/sbin/', '/lib/', '/lib64/', '/lib32/')
HOST_SOCKETS = ('/run/docker.sock', '/var/run/docker.sock', '/run/containerd/containerd.sock',
                '/run/podman/podman.sock', '/run/crio/crio.sock')
ROOT_GROUPS = ('docker', 'lxd', 'incus-admin', 'microk8s')
SOCKET_ACCESS_KINDS = ('users', 'groups', 'limited')     # who a runtime socket's ACL and group let write
API_PORT = 2375
# Docker loads this AppArmor profile for its containers, letting only its own daemon's label signal them, and keeps
# one already loaded: two daemons under different labels share whichever loaded first.
DOCKER_PROFILE = 'docker-default'

RULES = {
    'CONTAINER_ESCAPE': ('CRITICAL', ['T1611'], 'A process in a container\'s control group runs in the host\'s '
                                                'mount namespace: it has left its container.'),
    'ESCAPE_HOOK_SET': ('CRITICAL', ['T1611', 'T1546'],
                        'A kernel hook that container escapes overwrite now runs a program outside the system '
                        'folders, or one the host does not have.'),
    'RUNTIME_API_EXPOSED': ('CRITICAL', ['T1610', 'T1611'], 'The container runtime\'s API listens on unencrypted '
                                                             'TCP port 2375: anyone who reaches it is root.'),
    'RUNTIME_SOCKET_WORLD_WRITABLE': ('CRITICAL', ['T1611'], 'A container runtime socket can be written by every '
                                                              'account: every account is root.'),
    'CONTAINER_PRIVILEGED': ('HIGH', ['T1611'], 'A container now runs privileged, with every capability.'),
    'CONTAINER_RUNTIME_SOCKET': ('HIGH', ['T1610', 'T1611'], 'A container runtime socket is mounted into a '
                                                             'container: the container controls the runtime.'),
    'CONTAINER_HOST_PATH_MOUNTED': ('HIGH', ['T1611'], 'A host folder or file that hands over the machine is '
                                                        'mounted into a container.'),
    'CONTAINER_DANGEROUS_CAPABILITY': ('HIGH', ['T1611'], 'A container holds a capability that is a known way out '
                                                           'to the host.'),
    'CONTAINER_HOST_PID': ('HIGH', ['T1611'], 'A container shares the host\'s process namespace.'),
    'ESCAPE_HOOK_CHANGED': ('HIGH', ['T1546'], 'A kernel hook that container escapes overwrite changed.'),
    'RUNTIME_GROUP_MEMBER_ADDED': ('HIGH', ['T1098'], 'An account joined a group that controls containers, or a '
                                                      'container runtime socket\'s ACL now lets it write to the '
                                                      'socket, which is as good as root.'),
    'CONTAINER_HOST_NETWORK': ('MEDIUM', ['T1611'], 'A container shares the host\'s network namespace.'),
    'CONTAINER_UNCONFINED': ('MEDIUM', ['T1611'], 'A container runs with seccomp or AppArmor off.'),
    'CONTAINER_UNLISTED': ('MEDIUM', ['T1564', 'T1610'],
                           'A container runs with the host\'s root that the Docker API answering its socket does not '
                           'list: docker ps does not show it.'),
    'DOCKER_PROFILE_CLASH': ('MEDIUM', [], 'Two Docker daemons run under different AppArmor confinement and share '
                                          f'the profile named {DOCKER_PROFILE}: one of them cannot stop its own '
                                          'containers.'),
}
RISK_RULES = (('privileged', 'CONTAINER_PRIVILEGED'), ('socket:', 'CONTAINER_RUNTIME_SOCKET'),
              ('mount:', 'CONTAINER_HOST_PATH_MOUNTED'), ('cap:', 'CONTAINER_DANGEROUS_CAPABILITY'),
              ('host_pid', 'CONTAINER_HOST_PID'), ('host_net', 'CONTAINER_HOST_NETWORK'),
              ('seccomp_off', 'CONTAINER_UNCONFINED'), ('apparmor_off', 'CONTAINER_UNCONFINED'),
              ('not_listed', 'CONTAINER_UNLISTED'))


class ContainerError(ValueError):
    pass


def _now():
    return datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def _why():
    return '; run as root' if os.geteuid() else '; this machine hides them, as some sandboxes do'


def _text(path, limit=MAX_READ):
    try:
        with open(path, 'rb') as handle:
            return handle.read(limit).decode('utf-8', 'replace')
    except OSError:
        return None


def _link(path):
    try:
        return os.readlink(path)
    except OSError:
        return None


def _unescape(text):
    return re.sub(r'\\([0-7]{3})', lambda m: chr(int(m.group(1), 8)), text)


def mounts(text):
    """[(device, root, mountpoint, options, fstype)] from a mountinfo table. The kernel escapes only a space, tab,
    newline and backslash in a path, so a line ends at a newline alone: a carriage return, form feed or other break
    in a mount point is part of it."""
    out = []
    for line in (text or '').split('\n'):
        fields = line.split(' ')
        if '-' not in fields or len(fields) < 7:
            continue
        sep = fields.index('-')
        if sep + 1 >= len(fields):
            continue
        out.append((fields[2], _unescape(fields[3]), _unescape(fields[4]), fields[5], fields[sep + 1]))
    return out


def _host_paths(host_mounts):
    """{device: [(filesystem root, host mountpoint)]}: a Btrfs subvolume, for one, is mounted from /@, not /."""
    found = {}
    for device, root, point, _, _ in sorted(host_mounts, key=lambda m: len(m[2])):
        found.setdefault(device, []).append((root, point))
    return found


def _join(base, rest):
    return '/' + '/'.join(p for p in (base.strip('/'), rest.strip('/')) if p)


def _within(path, folder):
    return folder == '/' or path == folder or path.startswith(folder.rstrip('/') + '/')


def _outside(devices, device, inner):
    """Where a container's mount of (device, path in that filesystem) is on the host, or None."""
    best = None
    for fs_root, point in devices.get(device, ()):
        if _within(inner, fs_root) and (best is None or len(fs_root) > len(best[0])):
            best = (fs_root, point)
    if best is None:
        return None
    rest = inner[len(best[0].rstrip('/')):] if best[0] != '/' else inner
    return _join(best[1], rest)


def _helper(here, root):
    """Whether a process runs one of the installed runtime helper files, by device and inode."""
    try:
        running = os.stat(here / 'exe')
    except OSError:
        return False
    for path in RUNTIME_HELPERS:
        try:
            installed = os.stat(Path(root, path.lstrip('/')))
        except OSError:
            continue
        if (installed.st_dev, installed.st_ino) == (running.st_dev, running.st_ino):
            return True
    return False


def _risky_path(path):
    return path in HOST_FOLDERS or path.startswith(HOST_PREFIXES)


def container_of(cgroup_text):
    """(runtime, id) from a process's /proc/<pid>/cgroup, or None for a host process."""
    for runtime, pattern in _CGROUP:
        found = pattern.search(cgroup_text or '')
        if found:
            return runtime, next(g for g in found.groups() if g)
    return None


def _status(text):
    out = {}
    for line in (text or '').splitlines():
        key, _, value = line.partition(':')
        out[key] = value.strip()
    return out


def _start(proc):
    text = _text(proc / 'stat', 4096) or ''
    try:
        return int(text[text.rindex(')') + 2:].split()[19])
    except (ValueError, IndexError):
        return None


def docker_api(path, request='/containers/json'):
    """Ask the Docker socket a read-only question; None when it cannot be reached."""
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
            conn.settimeout(3)
            conn.connect(path)
            conn.sendall(f'GET {request} HTTP/1.0\r\nHost: docker\r\n\r\n'.encode())
            data = b''
            while len(data) <= MAX_API_BYTES:
                chunk = conn.recv(65536)
                if not chunk:
                    break
                data += chunk
    except OSError:
        return None
    head, _, body = data.partition(b'\r\n\r\n')
    if not head.startswith(b'HTTP/1.') or b' 200 ' not in head.split(b'\r\n', 1)[0] + b' ':
        return None
    try:
        return json.loads(body)
    except ValueError:
        return None


DOCKER_SOCKETS = ('run/docker.sock', 'var/run/docker.sock')


def _ask(root, api):
    """(the running containers the runtime's API lists, or None when none answers; whether that list is Docker's
    own, from a Docker socket or the stand-in ``api``, so that a Docker container missing from it is one
    ``docker ps`` does not show)."""
    if api is not None:
        listed = api()
        return listed, isinstance(listed, list)
    sock = next((p for p in (*(Path(root, s) for s in DOCKER_SOCKETS), Path(root, 'run/podman/podman.sock'))
                 if p.exists()), None)
    listed = docker_api(str(sock)) if sock else None
    return listed, isinstance(listed, list) and sock.name == 'docker.sock'


def _found(listed):
    found = {}
    for item in listed if isinstance(listed, list) else []:
        if isinstance(item, dict) and isinstance(item.get('Id'), str):
            names = item.get('Names') or ['']
            found[item['Id']] = (str(names[0]).lstrip('/')[:128], str(item.get('Image', ''))[:256])
    return found


def _names(root, api):
    """{container id: (name, image)} from the Docker API, when it answers."""
    return _found(_ask(root, api)[0])


def _record(root, ident):
    """(name, image, install) from Docker's own record of a running container (config.v2.json), for one the API
    did not list; None when no install holds a readable record for it. Read only: a regular file, not a link, bounded,
    and only when it names the same container."""
    if not re.fullmatch(r'[0-9a-f]{64}', ident or ''):
        return None
    for folder, install in DOCKER_RECORDS:
        try:
            fd = os.open(Path(root, folder, ident, 'config.v2.json'), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
                         | getattr(os, 'O_CLOEXEC', 0))
        except OSError:
            continue
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_RECORD_BYTES:
                continue
            with os.fdopen(os.dup(fd), 'rb') as handle:
                data = handle.read(MAX_RECORD_BYTES + 1)
        except OSError:
            continue
        finally:
            os.close(fd)
        try:
            record = json.loads(data) if len(data) <= MAX_RECORD_BYTES else None
        except ValueError:
            record = None
        if not isinstance(record, dict) or record.get('ID') != ident:
            continue
        name, config = record.get('Name'), record.get('Config')
        image = config.get('Image') if isinstance(config, dict) else None
        return (name.lstrip('/')[:128] if isinstance(name, str) else '',
                image[:256] if isinstance(image, str) else '', install)
    return None


def name_of(names, root, ident, installs=None):
    """(name, image) of a container: as its runtime's API listed it, or else from Docker's record of it, whose
    install is then noted in `installs`. A record found is kept, so a long watch reads each at most once; one not
    found is looked for again next time, since a container started after the API was asked has its record by the
    time its processes run."""
    found = names.get(ident)
    if found is not None:
        return found
    record = _record(root, ident)
    if record is None:
        return '', ''
    if installs is not None:
        installs[ident] = record[2]
    if len(names) < MAX_RECORDS_KEPT:
        names[ident] = record[:2]
    return record[:2]


def apparmor_enabled(root='/'):
    """True where the kernel runs AppArmor; elsewhere a process's security label is not AppArmor's to judge."""
    return (_text(Path(root, 'sys/module/apparmor/parameters/enabled'), 16) or '').strip() == 'Y'


def _apparmor_text(proc_dir):
    """A process's security label: AppArmor's own view where several security modules are stacked; the shared one
    otherwise. '' when it cannot be read."""
    label = _text(Path(proc_dir, 'attr/apparmor/current'), 4096)
    if label is None:
        label = _text(Path(proc_dir, 'attr/current'), 4096)
    return (label or '').strip().rstrip('\x00').strip()


def apparmor_off(proc_dir):
    """True when a process runs without an AppArmor profile, or one only complaining (it logs, blocks nothing)."""
    label = _apparmor_text(proc_dir)
    return label == 'unconfined' or label.endswith('(complain)')


def apparmor_label(proc_dir):
    """A process's AppArmor label as Docker reads its own to write docker-default: up to the first space, which
    drops the mode (' (enforce)'). None when it cannot be read."""
    return _apparmor_text(proc_dir).split(' ', 1)[0] or None


def _docker_daemon(here):
    """A Docker daemon run by root: dict(pid, start, program, profile), or None. A rootless daemon runs as its
    account, in its own user namespace, and loads no profile."""
    if (_text(here / 'comm', 256) or '').strip() != 'dockerd':
        return None
    exe = (_link(here / 'exe') or '').removesuffix(' (deleted)')
    uid = (_status(_text(here / 'status', 64 * 1024)).get('Uid') or '').split()
    if os.path.basename(exe) != 'dockerd' or uid[:1] != ['0']:
        return None
    return dict(pid=int(here.name), start=_start(here), program=exe, profile=apparmor_label(here))


def hooks(root='/'):
    """The kernel hooks escapes overwrite: {name: value}."""
    found = {}
    for name, path in (('core_pattern', 'proc/sys/kernel/core_pattern'), ('modprobe', 'proc/sys/kernel/modprobe'),
                       ('uevent_helper', 'sys/kernel/uevent_helper')):
        value = _text(Path(root, path), 4096)
        if value is not None:
            found[name] = value.strip()
    cgroups = Path(root, 'sys/fs/cgroup')
    try:
        folders = sorted(cgroups.iterdir())[:64]
    except OSError:
        folders = []
    for folder in folders:
        value = _text(folder / 'release_agent', 4096)
        if value is not None:
            found[f'release_agent:{folder.name}'] = value.strip()
    return found


def _hook_program(name, value):
    """The program a hook runs, or None when it runs nothing (or the kernel's own default).

    The kernel splits only core_pattern's pipe into words; modprobe, uevent_helper and release_agent are each run
    as one path, spaces and all."""
    if name == 'core_pattern':
        return value[1:].split()[0] if value.startswith('|') and value[1:].split() else None
    if name == 'modprobe' and value == '/sbin/modprobe':
        return None
    return value if value.strip() else None


def _resolved(root, program):
    """Where the program a hook names is, as the kernel finds it: with `..` and symbolic links followed.

    A relative name is left as it is: it is not in a system folder, wherever the kernel would look for it."""
    if not program.startswith('/'):
        return program
    if root == '/':
        return os.path.realpath(program)
    base = os.path.realpath(root)
    found = os.path.realpath(Path(base, program.lstrip('/')))
    if found.startswith(base + os.sep):
        return '/' + os.path.relpath(found, base)
    return os.path.normpath(program)     # a link out of the root being read: what it names there is not known


def _hook_findings(old, new, root):
    """Hooks that now run something: CRITICAL from outside the system folders, HIGH otherwise."""
    findings = []
    for name, value in sorted(new.items()):
        was = None if old is None else old.get(name)
        program = _hook_program(name, value)
        # Unchanged values were judged when recorded; a hook first seen now (a new cgroup hierarchy) is judged now.
        if program is None or (old is not None and was == value):
            continue
        # `/usr/bin/../../tmp/x`, or a link in /usr/bin to it, runs /tmp/x: the folder is judged where it leads.
        found = _resolved(root, program)
        # realpath drops `absent/..` and `file/..`, which the kernel cannot walk: whether the program is there is
        # asked of the path as written, as the kernel walks it.
        walked = os.path.exists(Path(root, program.lstrip('/')))
        if not found.startswith(SYSTEM_DIRS) or not walked or not os.path.exists(Path(root, found.lstrip('/'))):
            shown = program if found == program or not walked else f'{program} ({found})'
            findings.append(_finding('ESCAPE_HOOK_SET', f'hook:{name}', f'{name} runs {shown}', value=value[:512]))
        elif old is not None and was is not None:
            findings.append(_finding('ESCAPE_HOOK_CHANGED', f'hook:{name}', f'{name} changed from {was!r} to {value!r}',
                                     value=value[:512]))
    return findings


def _api_listeners(root):
    from .listener_watch import _listening
    try:
        found, _ = _listening(root)
    except OSError:
        return []
    return sorted({f'{address}:{port}' for protocol, address, port in found.values()
                   if protocol == 'tcp' and port == API_PORT})


def _open_sockets(root):
    out, seen = [], set()
    for shown in HOST_SOCKETS:
        try:
            info = os.stat(Path(root, shown.lstrip('/')))
        except OSError:
            continue
        if (info.st_dev, info.st_ino) in seen:
            continue
        seen.add((info.st_dev, info.st_ino))
        if stat.S_ISSOCK(info.st_mode) and info.st_mode & 0o002:
            out.append(shown)
    return out


_C_SPACE = ' \t\n\v\f\r'
_NSS_NUMBER = re.compile(r'[ \t\n\v\f\r]*([+-]?)([0-9]+)')


def _ids(root):
    """The local accounts and groups by number: ({uid: name}, {gid: name}), from /etc/passwd and /etc/group. A number
    is read as glibc reads it; a line whose number glibc rejects (a superscript or other non-ASCII digit, or one past
    32 bits) names nobody."""
    found = []
    for name in ('passwd', 'group'):
        names = {}
        for line in (_text(Path(root, 'etc', name)) or '').splitlines():
            fields = line.split(':')
            number = _nss_number(fields[2]) if len(fields) >= 3 and fields[0] else None
            if number is not None:
                names.setdefault(number, fields[0])
        found.append(names)
    return tuple(found)


def _socket_access(root):
    """Who, besides root and the root-equivalent groups, can write each runtime socket, and what could not be read.

    ({socket: dict(users=[accounts], groups=[groups], limited=[accounts])}, gaps). Connecting to a Unix socket needs
    only write permission. The accounts are those the socket's POSIX ACL names with write; the groups are its own
    group, where its group bits (with an ACL, the ACL's owning-group entry, cut to its mask) let it write, and those
    its ACL names. ``limited`` (where there are any) are the accounts the ACL names without write: Linux reads an
    account's own entry before any group's, so a group that can write does not let them.
    A number with no name in /etc/passwd or /etc/group is shown as the number. Everyone is
    RUNTIME_SOCKET_WORLD_WRITABLE's, and the root account is left out: it controls every container already."""
    users, groups = _ids(root)
    access, gaps, seen = {}, [], set()
    for shown in HOST_SOCKETS:
        path = Path(root, shown.lstrip('/'))
        try:
            info = os.stat(path)
        except OSError:
            continue
        if not stat.S_ISSOCK(info.st_mode) or (info.st_dev, info.st_ino) in seen:
            continue
        seen.add((info.st_dev, info.st_ino))
        try:
            acl = posix_acl.read(path)
        except (OSError, ValueError):
            gaps.append(f'the ACL on {shown} cannot be read, so the accounts it lets control containers are not known')
            acl = None      # judged by its mode alone, whose group bits are any ACL's mask
        if acl is None:
            grants = posix_acl.Grants(frozenset(), frozenset(), bool(info.st_mode & 0o020))
        else:
            grants = posix_acl.granted(acl, 0o2)
        accounts = sorted(users.get(uid, str(uid)) for uid in grants.users if uid != 0)
        gids = grants.groups | ({info.st_gid} if grants.owning_group else set())
        named = sorted({groups.get(gid, str(gid)) for gid in gids} - set(ROOT_GROUPS))
        limited = sorted(users.get(uid, str(uid)) for uid in
                         {ident for tag, _, ident in acl or () if tag == posix_acl.USER} - grants.users - {0})
        if accounts or named:
            access[shown] = dict(users=accounts, groups=named, **(dict(limited=limited) if limited else {}))
    return access, gaps


def _nss_number(field):
    """A user or group ID as glibc's files backend reads it (base 10), or None where it rejects the line: blanks and
    a sign may come first, any number of leading zeros, and nothing may follow the digits in the field. glibc 2.39
    rejects an ID past 4294967295 and a negative one other than -0, where strtoul would have wrapped or clamped them.
    """
    match = _NSS_NUMBER.fullmatch(field)
    if not match:
        return None
    digits = match.group(2).lstrip('0') or '0'
    if len(digits) > 10:  # past 32 bits, and maybe too long for int() to read
        return None
    value = int(digits)
    if value > 0xffffffff or (match.group(1) == '-' and value):
        return None
    return value


def _nss_lines(text, looked_up=True):
    """The lines of /etc/group or /etc/passwd as glibc reads them: each ends at a line feed, and a C string at a NUL.
    A lookup by name (nss_readline) drops the white space before a line and skips an empty or `#` line; initgroups,
    which gives an account its groups at login, reads every line as it is."""
    for read in (text or '').split('\n'):
        line = read.split('\0', 1)[0]
        if looked_up:
            line = line.lstrip(_C_SPACE)
            if not line or line.startswith('#'):
                continue
        yield line


def _nss_entry(line):
    """(name, group ID, members) for one /etc/group line as glibc's parser reads it, or None for a line it rejects.
    A member may have white space before it, which is dropped; anything else is part of its name."""
    fields = line.split(':', 3)
    number = _nss_number(fields[2]) if len(fields) >= 3 else None
    if number is None:
        return None
    members = {m.lstrip(_C_SPACE) for m in fields[3].split(',')} - {''} if len(fields) == 4 else set()
    return fields[0], number, members


def _group_members(root, also=()):
    """({group: members}, {group: accounts whose primary group it is}) for the root-equivalent groups, and for the
    groups named in ``also`` (those a runtime socket lets write to it, where the root account is left out), as glibc
    gives accounts their groups at login.

    A group's ID is the one a lookup by its name finds: the first line with that name (getgrnam), which is the group
    systemd gives a runtime's socket. An account then has that ID if it is listed in any line with the same ID, under
    whatever name, even one starting with `#`: initgroups reads every line of /etc/group, by ID. A member's name may
    have white space before it, and a carriage return is part of it. The account whose own group (its group ID in
    /etc/passwd, the first line with its name) is that ID has the group's access too, without being listed. A group
    in ``also`` that /etc/group does not name is given as its number, and has only the accounts whose own group it
    is."""
    group_text, passwd_text = _text(Path(root, 'etc/group')), _text(Path(root, 'etc/passwd'))
    wanted = set(ROOT_GROUPS) | set(also)
    ids = {}
    for line in _nss_lines(group_text):
        entry = _nss_entry(line)
        if entry and entry[0] in wanted:
            ids.setdefault(entry[0], entry[1])
    for group in sorted(set(also) - set(ids)):
        if group.isdigit():
            ids[group] = int(group)
    found = {group: set() for group in ids}
    for line in _nss_lines(group_text, looked_up=False):
        entry = _nss_entry(line)
        for group, number in ids.items():
            if entry and entry[1] == number:
                found[group] |= entry[2]
    primary, seen, superusers = {}, set(), set()
    for line in _nss_lines(passwd_text):
        fields = line.split(':', 4)
        # name:password:uid:gid:...; a line whose IDs glibc rejects is skipped, and a later one with its name is used.
        if len(fields) < 4 or (uid := _nss_number(fields[2])) is None or (gid := _nss_number(fields[3])) is None:
            continue
        name = fields[0]
        if name in seen or name[:1] in ('+', '-'):
            continue
        seen.add(name)
        if uid == 0:
            superusers.add(name)
        for group, number in ids.items():
            if gid == number:
                primary.setdefault(group, set()).add(name)
    for group, accounts in primary.items():
        found[group] |= accounts
    for group in set(also) - set(ROOT_GROUPS):
        if group in found:
            found[group] -= superusers
        if group in primary:
            primary[group] -= superusers
    return ({group: sorted(members) for group, members in found.items()},
            {group: sorted(accounts) for group, accounts in primary.items() if accounts})


def snapshot(*, root='/', api=None, settle=None):
    """Containers and what they share with the host, escaped processes, hooks and exposures."""
    proc = Path(root, 'proc')
    host = proc / '1'
    host_ns = {kind: _link(host / 'ns' / kind) for kind in ('mnt', 'pid', 'net', 'user')}
    gaps = []
    if host_ns['mnt'] is None:
        gaps.append('the host\'s namespaces (those of process 1) cannot be read' + _why())
    last = _text(proc / 'sys/kernel/cap_last_cap', 64)
    last = int(last) if last and last.strip().isdigit() else 40
    everything = (1 << (last + 1)) - 1
    devices = _host_paths(mounts(_text(host / 'mountinfo')))
    listing, judged = _ask(root, api)
    names = _found(listing)
    armored = apparmor_enabled(root)
    listed, installs = set(names), {}     # named by a runtime's API; named from a record, by its install
    containers, escaped, hidden, daemons = {}, [], 0, []
    try:
        pids = sorted((int(p.name) for p in proc.iterdir() if p.name.isdigit()))[:MAX_PROCESSES]
    except OSError:
        pids = []
        gaps.append('/proc cannot be listed')
    for pid in pids:
        here = proc / str(pid)
        owner = container_of(_text(here / 'cgroup', 64 * 1024))
        if owner is None:
            daemon = _docker_daemon(here) if armored else None
            if daemon:
                daemons.append(daemon)
            continue
        runtime, ident = owner
        mnt = _link(here / 'ns/mnt')
        if mnt is None:
            hidden += 1
            continue
        exe = (_link(here / 'exe') or '').removesuffix(' (deleted)')
        comm = (_text(here / 'comm', 256) or '').strip()
        if host_ns['mnt'] and mnt == host_ns['mnt']:
            if not _helper(here, root):
                escaped.append(dict(pid=pid, start=_start(here), program=exe or comm, container=f'{runtime}:{ident}'))
            continue
        status = _status(_text(here / 'status', 64 * 1024))
        try:
            caps = int(status.get('CapEff', '0'), 16)
        except ValueError:
            caps = 0
        name, image = (name_of(names, root, ident, installs) if runtime == 'docker'
                       else names.get(ident, ('', '')))
        # One entry per container, by its id: names are chosen once every container is known (below).
        entry = containers.setdefault((runtime, ident), dict(runtime=runtime, id=ident, name=name, image=image,
                                                             risks=set(), processes=[]))
        if len(entry['processes']) < 5:
            entry['processes'].append(dict(pid=pid, start=_start(here), program=exe or comm))
        risks = entry['risks']
        # In its own user namespace, a container's root and capabilities are not the host's.
        if _link(here / 'ns/user') == host_ns['user']:
            if caps & everything == everything:
                risks.add('privileged')
            else:
                risks.update(f'cap:{n}' for n in DANGEROUS_CAPS if caps >> CAPS.index(n) & 1)
        if host_ns['pid'] and _link(here / 'ns/pid') == host_ns['pid']:
            risks.add('host_pid')
        if host_ns['net'] and _link(here / 'ns/net') == host_ns['net']:
            risks.add('host_net')
        if status.get('Seccomp') == '0' and 'privileged' not in risks:
            risks.add('seccomp_off')
        # Docker confines each container with its own profile (docker-default) where AppArmor runs.
        if armored and 'privileged' not in risks and apparmor_off(here):
            risks.add('apparmor_off')
        # Running with the host's root, yet missing from the list Docker's API gave: a container `docker ps` does
        # not show (another daemon's, or one started through containerd or runc directly). A rootless container
        # belongs to its user's own daemon, which the system socket cannot see by design.
        if judged and runtime == 'docker' and ident not in listed and _link(here / 'ns/user') == host_ns['user']:
            risks.add('not_listed')
        for device, inner, point, options, _ in mounts(_text(here / 'mountinfo')):
            outside = _outside(devices, device, inner)
            if os.path.basename(point) in SOCKETS or (outside and os.path.basename(outside) in SOCKETS):
                risks.add(f'socket:{outside or point}')
            elif outside and _risky_path(outside) and point != '/':
                risks.add(f'mount:{outside}' + ('' if options.split(',')[0] == 'rw' else ' (read-only)'))
    if hidden:
        gaps.append(f'{hidden} container processes could not be inspected' + _why())
    if escaped:
        # Still there, the same process, still in the host's namespace: not a runtime caught mid-start.
        (settle or (lambda: time.sleep(SETTLE_SECONDS)))()
        escaped = [e for e in escaped if _start(proc / str(e['pid'])) == e['start']
                   and _link(proc / str(e['pid']) / 'ns/mnt') == host_ns['mnt']]
    unlisted = {key for key, entry in containers.items() if 'not_listed' in entry['risks']}
    if unlisted:
        # Asked again: a container started after the first answer is listed now. Only Docker's list, given again,
        # confirms one is missing: a request that fails the second time confirms nothing.
        second, confirmed = _ask(root, api)
        again = _found(second) if confirmed else None
        for key in unlisted:
            if again is None or key[1] in again:
                containers[key]['risks'].discard('not_listed')
    containers = _keyed(containers, listed, installs)
    for entry in containers.values():
        if 'privileged' in entry['risks']:
            entry['risks'] = {r for r in entry['risks']
                              if not r.startswith('cap:') and r not in ('seccomp_off', 'apparmor_off')}
        entry['risks'] = sorted(entry['risks'])
    if len(daemons) > 1 and any(d['profile'] is None for d in daemons):
        gaps.append(f'{len(daemons)} Docker daemons run, and the AppArmor confinement of some cannot be read, so '
                    f'whether they share {DOCKER_PROFILE} cannot be told' + _why())
    access, unread = _socket_access(root)
    members, primary = _group_members(root, {group for entry in access.values() for group in entry['groups']})
    for group, sockets in _socket_holders(dict(socket_access=access), 'groups').items():
        # An account the ACL names without write on every socket the group can write gets nothing from the group.
        held = set.intersection(*(set(access[path].get('limited', [])) for path in sockets))
        members[group] = [m for m in members.get(group, []) if m not in held]
        if group in primary:
            primary[group] = [m for m in primary[group] if m not in held]
            if not primary[group]:
                del primary[group]
    return dict(containers=containers, escaped=escaped, hooks=hooks(root), api_listeners=_api_listeners(root),
                open_sockets=_open_sockets(root), groups=members, primary_groups=primary, socket_access=access,
                docker_daemons=daemons, gaps=gaps + unread)


def _keyed(containers, listed, installs):
    """{'runtime:name': entry} from {(runtime, id): entry}. Docker names are unique within one daemon only, and two
    Docker installs can run side by side. A container its runtime's API listed keeps its name; one named from its
    record keeps the install it belongs to as well (`name@system`, `name@snap`), whatever else runs, so its key
    never passes to another container's when one starts or stops. One with no name is keyed by its id. A key taken
    all the same, which one daemon's unique names rule out, keeps the id as well rather than merge two."""
    keyed = {}
    for (runtime, ident), entry in sorted(containers.items()):
        name = entry['name']
        if not name:
            key = f'{runtime}:{ident[:12]}'
        elif ident in listed or ident not in installs:
            key = f'{runtime}:{name}'
        else:
            key = f'{runtime}:{name}@{installs[ident]}'
        if key in keyed:
            key = f'{key}@{ident[:12]}'
        keyed[key] = entry
    return keyed


# ------------------------------------------------------------------ baseline and check

def _write(path, value):
    path = Path(path).expanduser()
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    handle, temporary = tempfile.mkstemp(prefix='.containers-', dir=path.parent)
    try:
        os.fchmod(handle, 0o600)
        with os.fdopen(handle, 'w', encoding='utf-8') as stream:
            json.dump(value, stream, sort_keys=True, separators=(',', ':'))
        os.replace(temporary, path)
    except BaseException:
        if os.path.exists(temporary):
            os.unlink(temporary)
        raise


def _read(path):
    path = Path(path).expanduser()
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        raise ContainerError(f'no container baseline at {path}; run megalodon containers baseline') from None
    except OSError as exc:
        raise ContainerError(f'container baseline {path} cannot be opened: {exc.strerror}') from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise ContainerError(f'container baseline {path} must be a mode-600 file owned by you')
        raw = os.read(fd, MAX_MANIFEST_BYTES + 1)
    finally:
        os.close(fd)
    try:
        value = json.loads(raw)
    except (ValueError, RecursionError):
        raise ContainerError('container baseline is not valid JSON') from None
    # Each part must have the type the comparison reads: a baseline changed by hand or by someone else is refused
    # with this message, not a traceback.
    shapes = dict(containers=dict, hooks=dict, groups=dict, primary_groups=dict, socket_access=dict, root=str)
    if type(value) is not dict or value.get('schema') != SCHEMA or type(value.get('containers')) is not dict or \
            any(key in value and type(value[key]) is not kind for key, kind in shapes.items()) or \
            not all(type(entry) is dict and _strings(entry.get('risks', []))
                    for entry in value['containers'].values()) or \
            not all(_strings(members) for members in value.get('groups', {}).values()) or \
            not all(type(entry) is dict and all(_strings(entry.get(kind, [])) for kind in SOCKET_ACCESS_KINDS)
                    for entry in value.get('socket_access', {}).values()):
        raise ContainerError('container baseline has an unsupported format')
    return value


def _strings(value):
    return type(value) is list and all(type(item) is str for item in value)


def _finding(rule, subject, detail, **extra):
    severity, techniques, summary = RULES[rule]
    return dict(rule_id=rule, severity=severity, techniques=techniques, subject=subject, detail=detail,
                summary=summary, **extra)


def _label(key, entry):
    image = f" ({entry['image']})" if entry.get('image') else ''
    return f'{key}{image}'


def _always(state, root):
    """What is reported on every run, accepted or not: escapes, the open API and open sockets, and Docker daemons
    that share one AppArmor profile."""
    findings = []
    for item in state['escaped']:
        findings.append(_finding('CONTAINER_ESCAPE', f"process:{item['pid']}",
                                 f"{item['program']} (pid {item['pid']}) is in {item['container']}'s control group "
                                 'but runs in the host\'s mount namespace',
                                 evidence=dict(processes=[dict(pid=item['pid'], start=item['start'],
                                                               program=item['program'])])))
    for listener in state['api_listeners']:
        findings.append(_finding('RUNTIME_API_EXPOSED', f'listener:{listener}',
                                 f'the container runtime API listens unencrypted on {listener}'))
    for path in state['open_sockets']:
        findings.append(_finding('RUNTIME_SOCKET_WORLD_WRITABLE', f'file:{path}', f'{path} can be written by everyone',
                                 path=path))
    daemons = state.get('docker_daemons') or []
    # Two labels that differ are a clash whatever the others are; one that cannot be read is a gap of its own.
    if len({d['profile'] for d in daemons} - {None}) > 1:
        shown = '; '.join(f"{d['program']} (pid {d['pid']}, {d['profile'] or 'label not readable'})"
                          for d in daemons[:5])
        findings.append(_finding(
            'DOCKER_PROFILE_CLASH', f'apparmor:{DOCKER_PROFILE}',
            f'{len(daemons)} Docker daemons run under different AppArmor confinement: {shown}. Each loads a profile '
            f'named {DOCKER_PROFILE} for its containers that lets only itself stop them, and keeps one already '
            'loaded: whichever daemon loaded it first (at boot, the one that started first) is the only one that can '
            'stop containers, so the other cannot stop its own',
            profiles={str(d['pid']): d['profile'] for d in daemons[:5]},
            evidence=dict(processes=[dict(pid=d['pid'], start=d['start'], program=d['program']) for d in daemons[:5]])))
    return findings


def compare(old, new, *, root='/'):
    findings = _always(new, root) + _hook_findings(old.get('hooks', {}), new['hooks'], root)
    for key, entry in sorted(new['containers'].items()):
        before = set(old['containers'].get(key, {}).get('risks', []))
        for risk in entry['risks']:
            if risk in before:
                continue
            rule = next(r for prefix, r in RISK_RULES if risk.startswith(prefix))
            what = risk.split(':', 1)[1] if ':' in risk else risk.replace('_', ' ')
            findings.append(_finding(rule, f'container:{key}:{risk}', f'{_label(key, entry)}: {what}',
                                     container=key, evidence=dict(processes=entry['processes'][:1])))
    findings += _control_findings(old, new)
    findings.sort(key=lambda f: (RANK.index(f['severity']), f['subject']))
    added = sorted(set(new['containers']) - set(old['containers']))
    removed = sorted(set(old['containers']) - set(new['containers']))
    return findings, added, removed


def _socket_holders(state, kind):
    """{account or group: sockets} from a state's socket_access: those the sockets let write to them, by ``kind``."""
    found = {}
    for path, entry in sorted(state.get('socket_access', {}).items()):
        for name in entry.get(kind, []):
            found.setdefault(name, []).append(path)
    return found


def _control_findings(old, new):
    """Accounts that now control containers: new members of a group that does (a root-equivalent group, or one a
    runtime socket lets write to it), and accounts a socket's ACL now lets write to it. Against a baseline from before
    the sockets' groups and ACLs were read, those they let in are reported once, as first checked now."""
    findings, first = [], 'socket_access' not in old
    writes = _socket_holders(new, 'groups')
    for group, members in sorted(new['groups'].items()):
        primary = set(new.get('primary_groups', {}).get(group, []))
        sockets = writes.get(group)
        known = group in old.get('groups', {})
        where = f", which can {'now ' if not known and not first else ''}write {', '.join(sockets)}" if sockets else ''
        for member in sorted(set(members) - set(old.get('groups', {}).get(group, []))):
            late = False
            if sockets and not known:
                # The group is followed for the first time: its members did not join it, it gained the socket.
                own = 'has the {} group as its own (primary) group' if member in primary else 'is in the {} group'
                detail, late = f'{member} {own.format(group)}{where}', first
            elif any(member in old.get('socket_access', {}).get(path, {}).get('limited', []) for path in sockets or ()):
                detail = f'{member} is in the {group} group{where}, and the ACL no longer limits {member} to reading'
            elif member not in primary:
                detail = f'{member} joined the {group} group{where}'
            elif 'primary_groups' in old:
                detail = f'{member} now has the {group} group as its own (primary) group{where}'
            else:       # a baseline from before primary groups were read
                detail, late = f'{member} has the {group} group as its own (primary) group{where}', True
            extra = dict(sockets=sockets) if sockets else {}
            findings.append(_finding('RUNTIME_GROUP_MEMBER_ADDED', f'account:{member}',
                                     detail + (' (first checked now)' if late else ''), account=member, group=group,
                                     **extra))
    before = _socket_holders(old, 'users')
    for account, sockets in sorted(_socket_holders(new, 'users').items()):
        gained = [path for path in sockets if path not in before.get(account, [])]
        if gained:
            acl = 'its ACL' if len(gained) == 1 else 'their ACLs'
            findings.append(_finding('RUNTIME_GROUP_MEMBER_ADDED', f'account:{account}',
                                     f"{account} can write {', '.join(gained)} by {acl}"
                                     + (' (first checked now)' if first else ''), account=account, sockets=gained))
    return findings


def _recorded(state):
    return dict(containers={k: dict(runtime=v['runtime'], name=v['name'], image=v['image'], risks=v['risks'])
                            for k, v in state['containers'].items()},
                hooks=state['hooks'], groups=state['groups'], primary_groups=state.get('primary_groups', {}),
                socket_access=state.get('socket_access', {}))


def _summary(state):
    return [dict(container=k, runtime=v['runtime'], image=v['image'], risks=v['risks'])
            for k, v in sorted(state['containers'].items())]


def baseline(manifest=DEFAULT_MANIFEST, *, replace=False, root='/', api=None, settle=None):
    path = Path(manifest).expanduser()
    if path.exists() and not replace:
        raise ContainerError(f'{path} exists; use accept to record the reviewed state')
    state = snapshot(root=root, api=api, settle=settle)
    _write(path, dict(schema=SCHEMA, recorded_at=_now(), root=os.path.realpath(root), **_recorded(state)))
    # An escape, an open API or socket, or a hook run from outside the system is reported now, not recorded.
    return dict(schema=REPORT_SCHEMA, action='baseline', manifest=str(path), containers=_summary(state),
                findings=sorted(_always(state, root) + _hook_findings(None, state['hooks'], root),
                                key=lambda f: (RANK.index(f['severity']), f['subject'])),
                gaps=state['gaps'])


def check(manifest=DEFAULT_MANIFEST, *, root=None, api=None, settle=None):
    old = _read(manifest)
    root = root or old.get('root', '/')
    new = snapshot(root=root, api=api, settle=settle)
    findings, added, removed = compare(old, new, root=root)
    return dict(schema=REPORT_SCHEMA, action='check', manifest=str(Path(manifest).expanduser()), checked_at=_now(),
                baseline_recorded_at=old.get('recorded_at'), findings=findings, added=added, removed=removed,
                containers=_summary(new), gaps=new['gaps'],
                note='After review, `megalodon containers accept` records the current containers.')


def accept(manifest=DEFAULT_MANIFEST, *, root=None, api=None, settle=None):
    old = _read(manifest)
    return dict(baseline(manifest, replace=True, root=root or old.get('root', '/'), api=api, settle=settle),
                action='accept')


# ------------------------------------------------------------------ live: escapes as they start

COOLDOWN_SECONDS = 3600         # The same program from the same container is reported once an hour.
MAX_TRACKED = 65536


def _namespace_number(link):
    found = re.fullmatch(r'mnt:\[(\d+)\]', link or '')
    return int(found.group(1)) if found else None


def host_mount_namespace(root='/'):
    """(the host's mount namespace number, where it was read): process 1's, or this process's own where process
    1 cannot be read (this process then has to run on the host itself). (None, None) when neither can be."""
    for source in ('1', 'self'):
        number = _namespace_number(_link(Path(root, 'proc', source, 'ns/mnt')))
        if number is not None:
            return number, ('process 1' if source == '1' else 'this process')
    return None, None


def _helper_files(root='/'):
    """{(device, inode): path} of the installed runtime helpers."""
    found = {}
    for path in RUNTIME_HELPERS:
        try:
            info = os.stat(Path(root, path.lstrip('/')))
        except OSError:
            continue
        found[(info.st_dev, info.st_ino)] = path
    return found


class EscapeWatch:
    """Report each program started in the host's mount namespace from a container's control group, as the kernel
    starts it (an :class:`exec_trace.ExecTrace`), so an escape that finishes within a second is reported too."""

    def __init__(self, emit, trace, *, root='/', api=None, clock=time.monotonic, notice=None):
        self.emit, self.trace, self.root, self.clock = emit, trace, root, clock
        # Told how many records the trace's ring buffer had no room for, each time more are lost: an escape among
        # them is not reported.
        self.notice = notice or (lambda dropped: None)
        self.host_mnt, self.host_from = host_mount_namespace(root)
        if self.host_mnt is None:
            raise ContainerError('the host\'s mount namespace cannot be read' + _why())
        self.helpers = _helper_files(root)
        self.names = _names(root, api)
        self.exes = {}                  # pid -> the executable of its last exec, by (device, inode)
        self.last = {}
        self.stats = dict(execs=0, escapes=0, repeats=0, runtime_steps=0, dropped=0)

    def _remember(self, pid, exe):
        self.exes.pop(pid, None)
        self.exes[pid] = exe
        if len(self.exes) > MAX_TRACKED:
            self.exes.pop(next(iter(self.exes)))

    def _parent_helper(self, pid):
        """(device, inode) of the installed runtime helper the process ``pid`` ran when its child's exec was
        traced: as the trace last saw it (its exec, or its parent's at its fork), or from /proc for a process
        the trace has not seen. None when it is not one."""
        exe = self.exes.get(pid)
        if exe is None:
            try:
                info = os.stat(Path(self.root, 'proc', str(pid), 'exe'))
            except OSError:
                return None
            exe = (info.st_dev, info.st_ino)
        return exe if exe in self.helpers else None

    def _runtime_step(self, record):
        """A runtime's own setup step: an installed runtime helper (by device and inode) running itself again
        from a sealed copy, as runc's init does (the same inode number on a private mount, or, before runc 1.2,
        a deleted in-memory copy named runc_cloned). It may already be in the container's control group."""
        if record['exe_file'] in self.helpers:
            return True
        helper = self._parent_helper(record['parent'])
        if helper is None:
            return False
        sealed = record['exe_file'] is not None and record['exe_file'][1] == helper[1]
        cloned = record['deleted'] and record['path'].startswith('/memfd:runc_cloned')
        return sealed or cloned

    def handle(self, record):
        if record.get('kind') == 'fork':
            # A new process runs its parent's program: a reused process ID forgets what ran under it before.
            inherited = self.exes.get(record['parent'])
            if inherited is None:
                self.exes.pop(record['pid'], None)
            else:
                self._remember(record['pid'], inherited)
            return []
        if record.get('kind') != 'exec':
            return []
        self.stats['execs'] += 1
        pid = record['pid']
        if record.get('exe_file') is not None:
            self._remember(pid, record['exe_file'])
        else:
            self.exes.pop(pid, None)
        if record.get('mnt_ns') != self.host_mnt:
            return []
        owner = container_of(record.get('cgroup'))
        if owner is None:
            return []
        if not self._runtime_step(record):
            self.helpers = _helper_files(self.root)      # A runtime upgraded since: its new files.
        if self._runtime_step(record):
            self.stats['runtime_steps'] += 1
            return []
        runtime, ident = owner
        name, image = (name_of(self.names, self.root, ident) if runtime == 'docker'
                       else self.names.get(ident, ('', '')))
        container = f'{runtime}:{ident}'
        program = record['path'] or record['comm']
        mark, now = (container, program), self.clock()
        if now - self.last.get(mark, -1e18) < COOLDOWN_SECONDS:
            self.stats['repeats'] += 1
            return []
        self.last[mark] = now
        if len(self.last) > MAX_TRACKED:
            self.last.clear()
        self.stats['escapes'] += 1
        label = f"{container} ({name}{', ' + image if image else ''})" if name else container
        found = _finding('CONTAINER_ESCAPE', f'process:{pid}',
                         f"{program} (pid {pid}) started in {label}'s control group in the host's mount namespace",
                         container=container, detected_at=_now(),
                         evidence=dict(processes=[dict(pid=pid, start=record['start'], program=program)],
                                       argv=record['argv'][:8],
                                       traced=dict(parent=record['parent'], uid=record['uid'],
                                                   comm=record['comm'])))
        self.emit(found)
        return [found]

    def run(self, stop, timeout=0.5):
        while not stop.is_set():
            self.trace.wait(timeout)
            for record in self.trace.drain():
                self.handle(record)
            self._dropped()

    def _dropped(self):
        dropped = self.trace.dropped()
        if dropped > self.stats['dropped']:
            self.stats['dropped'] = dropped
            self.notice(dropped)

    def close(self):
        self.trace.close()
