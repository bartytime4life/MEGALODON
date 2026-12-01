"""Kernel confinement for a Stage 0 process: a seccomp filter it installs on itself and cannot remove.

Once applied, the kernel refuses this process, and every thread it has, the system calls that reach the network,
run a program, start a process or thread, open a file for writing or change one, act on another process, or change
the kernel, mounts or namespaces. Writing to descriptors already open (standard output) still works, so the status
can be printed. Nothing can lift the filter: it holds until the process exits, and no descendant can be started.

Linux on x86-64 only, where each number below is checked against the kernel's own table. Elsewhere it reports
itself unavailable and installs nothing.
"""

import ctypes
import errno
import platform
import struct
import sys

try:
    import resource
except ImportError:         # Windows has no resource module, and is never confined (supported() is false there)
    resource = None

MECHANISM = 'seccomp'
DENIED_EFFECTS = ('network', 'program_execution', 'new_processes_and_threads', 'file_writes_and_changes',
                  'other_processes', 'kernel_mount_and_namespace_changes')

# x86-64 system call numbers (arch/x86/entry/syscalls/syscall_64.tbl).
SYSCALLS = {
    # The network, by any socket, and the ways to send on one already open.
    'socket': 41, 'socketpair': 53, 'connect': 42, 'bind': 49, 'listen': 50, 'accept': 43, 'accept4': 288,
    'sendto': 44, 'sendmsg': 46, 'sendmmsg': 307, 'shutdown': 48, 'setsockopt': 54,
    # Receiving descriptors (SCM_RIGHTS) through an inherited socket would hand this process writable files after
    # the filter: recvmsg and recvmmsg carry them, recvfrom cannot.
    'recvmsg': 47, 'recvmmsg': 299,
    # Programs, processes and threads.
    'execve': 59, 'execveat': 322, 'fork': 57, 'vfork': 58, 'clone': 56,
    # Writing to and changing files.
    'creat': 85, 'open_by_handle_at': 304, 'rename': 82, 'renameat': 264, 'renameat2': 316, 'unlink': 87,
    'unlinkat': 263, 'rmdir': 84, 'mkdir': 83, 'mkdirat': 258, 'mknod': 133, 'mknodat': 259, 'link': 86,
    'linkat': 265, 'symlink': 88, 'symlinkat': 266, 'chmod': 90, 'fchmod': 91, 'fchmodat': 268, 'fchmodat2': 452,
    'chown': 92, 'fchown': 93, 'lchown': 94, 'fchownat': 260, 'truncate': 76, 'ftruncate': 77, 'fallocate': 285,
    'utime': 132, 'utimes': 235, 'utimensat': 280, 'futimesat': 261, 'setxattr': 188, 'lsetxattr': 189,
    'fsetxattr': 190, 'removexattr': 197, 'lremovexattr': 198, 'fremovexattr': 199,
    # io_uring and Linux AIO carry out reads, writes and connections without the calls above.
    'io_uring_setup': 425, 'io_uring_enter': 426, 'io_uring_register': 427, 'io_setup': 206, 'io_submit': 209,
    # Other processes.
    # process_vm_readv is refused, but reading is not confined: /proc/<pid>/mem can be read where it may be traced.
    'ptrace': 101, 'process_vm_writev': 311, 'process_vm_readv': 310, 'process_madvise': 440, 'pidfd_getfd': 438, 'kill': 62,
    'tkill': 200, 'tgkill': 234, 'rt_sigqueueinfo': 129, 'rt_tgsigqueueinfo': 297, 'pidfd_send_signal': 424,
    'migrate_pages': 256, 'move_pages': 279,
    # Memory policy and locking: with privilege, mbind (MPOL_MF_MOVE_ALL) moves pages other processes share to
    # another NUMA node, and a lock pins them; this process needs neither.
    'mbind': 237, 'set_mempolicy': 238, 'set_mempolicy_home_node': 450, 'mlock': 149, 'mlock2': 325,
    'mlockall': 151, 'process_mrelease': 448, 'setpriority': 141, 'sched_setparam': 142,
    'sched_setscheduler': 144, 'sched_setaffinity': 203, 'sched_setattr': 314, 'ioprio_set': 251,
    # Locks on a file opened only to read still block other processes (fcntl's are judged below).
    'flock': 73,
    # Kernel objects shared through an inherited descriptor, changed whatever the descriptor's access mode: another
    # process's inotify watches, fanotify marks, epoll interest list, timer and signal mask.
    'inotify_add_watch': 254, 'inotify_rm_watch': 255, 'fanotify_mark': 301, 'epoll_ctl': 233,
    'epoll_ctl_old': 214, 'timerfd_settime': 286, 'signalfd': 282, 'signalfd4': 289,
    # Mounts, namespaces, the kernel and host-wide state.
    'mount': 165, 'umount2': 166, 'pivot_root': 155, 'chroot': 161, 'open_tree': 428, 'move_mount': 429,
    'fsopen': 430, 'fsconfig': 431, 'fsmount': 432, 'fspick': 433, 'mount_setattr': 442, 'setns': 308,
    'unshare': 272, 'bpf': 321, 'perf_event_open': 298, 'init_module': 175, 'finit_module': 313,
    'delete_module': 176, 'kexec_load': 246, 'kexec_file_load': 320, 'reboot': 169, 'swapon': 167,
    'swapoff': 168, 'quotactl': 179, 'acct': 163, 'settimeofday': 164, 'clock_settime': 227, 'adjtimex': 159,
    'clock_adjtime': 305, 'sethostname': 170, 'setdomainname': 171, 'keyctl': 250, 'add_key': 248,
    'request_key': 249, 'fanotify_init': 300, 'syslog': 103, 'iopl': 172, 'ioperm': 173, 'vhangup': 153,
    'quotactl_fd': 443,
    # Resource limits are set through prlimit64 only, judged below: so the core-file limit stays 0.
    'setrlimit': 160, '_sysctl': 156, 'uselib': 134, 'create_module': 174, 'nfsservctl': 180,
    # System V and POSIX IPC, whole: objects other processes made can be changed, consumed or removed by id.
    'shmget': 29, 'shmat': 30, 'shmctl': 31, 'semget': 64, 'semop': 65, 'semctl': 66, 'semtimedop': 220,
    'msgget': 68, 'msgsnd': 69, 'msgrcv': 70, 'msgctl': 71, 'mq_open': 240, 'mq_unlink': 241, 'mq_timedsend': 242,
    'mq_timedreceive': 243, 'mq_notify': 244, 'mq_getsetattr': 245,
}
# Refused as not implemented, so a C library falls back to a call this filter can judge (clone3 to clone):
# their arguments sit in memory a filter cannot read.
NOT_IMPLEMENTED = {'clone3': 435, 'openat2': 437}
# Every call newer than the last one reviewed here (lsm_list_modules) is refused as not implemented, until it is
# reviewed: a kernel adds calls (setxattrat, file_setattr) a list of refusals would otherwise let through.
NEWEST_REVIEWED = 461
# Judged by an argument: the open flags; the device and file requests (ioctl) and descriptor operations (fcntl),
# each by a list of the read-only ones Python itself uses, every other refused (an ioctl on a file opened to read
# can still set its flags, a fcntl lock can block another process); and resource limits and the process group,
# this process's own only (a child made before the filter could otherwise be moved to another group).
OPEN, OPENAT, IOCTL, FCNTL, PRLIMIT64, MADVISE, SETPGID, PRCTL = 2, 257, 16, 72, 302, 28, 109, 157
# A crash must not write a core file or start the host's crash handler: the kernel does either itself, outside every
# call judged here. Before the filter the process is made not dumpable, and its core-file limit is set to 1, below
# the smallest core file the kernel writes and the value at which it refuses to pipe a crash to a handler (its guard
# against a crashing handler) even where fs.suid_dumpable is 2. Neither can be undone: prctl's PR_SET_DUMPABLE is
# refused, and prlimit64 may read limits but not set them.
PR_GET_DUMPABLE, PR_SET_DUMPABLE = 3, 4
CORE_LIMIT = (1, 1)
# MADV_HWPOISON and MADV_SOFT_OFFLINE: with privilege, they take a physical page, one other processes may share,
# out of use.
MADVISE_REFUSED = (100, 101)
# TCGETS (isatty), TIOCGPGRP, TIOCGWINSZ (terminal size), FIONREAD, FIONCLEX and FIOCLEX (inheritable, this process's
# own descriptor table). Not FIONBIO: the blocking mode belongs to the open file, which an inherited descriptor
# shares with the process it came from (a non-blocking shared standard output breaks that process's writes).
IOCTL_ALLOWED = (0x5401, 0x540F, 0x5413, 0x541B, 0x5450, 0x5451)
# F_DUPFD, F_GETFD, F_SETFD, F_GETFL, F_GETLK, F_GETOWN, F_OFD_GETLK, F_DUPFD_CLOEXEC, F_GETPIPE_SZ, F_GET_SEALS:
# no lock is taken, no other process is signalled or notified, and nothing an inherited descriptor shares changes.
# Not F_SETFL: the open file's flags are shared with the process the descriptor came from (O_ASYNC would send it
# SIGIO, which ends a process by default; O_NONBLOCK breaks its writes).
FCNTL_ALLOWED = (0, 1, 2, 3, 5, 9, 36, 1030, 1032, 1034)
# O_WRONLY, O_RDWR, O_CREAT, O_TRUNC (Linux). An append can write only with one of the first two; read-only with
# O_APPEND writes nothing.
WRITE_FLAGS = 0o1 | 0o2 | 0o100 | 0o1000

AUDIT_ARCH_X86_64 = 0xC000003E
X32_SYSCALL_BIT = 0x40000000
SECCOMP_RET_KILL_PROCESS, SECCOMP_RET_ERRNO, SECCOMP_RET_ALLOW = 0x80000000, 0x00050000, 0x7FFF0000
PR_SET_NO_NEW_PRIVS, SYS_SECCOMP, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC = 38, 317, 1, 1
# struct seccomp_data: nr at 0, arch at 4, args[i] at 16 + 8 i (the low half first, on x86-64).
_NR, _ARCH = 0, 4
LD, JEQ, JGE, JSET, RET = 0x20, 0x15, 0x35, 0x45, 0x06     # BPF_LD|W|ABS, BPF_JMP|JEQ/JGE/JSET|K, BPF_RET|K


def _arg(index):
    return 16 + 8 * index


def program():
    """The filter, as (code, true jump, false jump, value) instructions; jumps are resolved from labels."""
    code = [(LD, None, None, _ARCH), (JEQ, 'arch_ok', None, AUDIT_ARCH_X86_64), ('kill',),
            ('arch_ok',), (LD, None, None, _NR), (JGE, 'deny', None, X32_SYSCALL_BIT),
            (JGE, 'enosys', None, NEWEST_REVIEWED + 1)]
    code += [(JEQ, 'deny', None, number) for number in sorted(SYSCALLS.values())]
    code += [(JEQ, 'enosys', None, number) for number in sorted(NOT_IMPLEMENTED.values())]
    code += [(JEQ, 'open', None, OPEN), (JEQ, 'openat', None, OPENAT), (JEQ, 'ioctl', None, IOCTL),
             (JEQ, 'fcntl', None, FCNTL), (JEQ, 'prlimit', None, PRLIMIT64), (JEQ, 'madvise', None, MADVISE),
             (JEQ, 'own_pid', None, SETPGID), (JEQ, 'prctl', None, PRCTL), ('allow',),
             ('prctl',), (LD, None, None, _arg(0)), (JEQ, 'deny', None, PR_SET_DUMPABLE), ('allow',),
             ('madvise',), (LD, None, None, _arg(2)), *[(JEQ, 'deny', None, n) for n in MADVISE_REFUSED],
             ('allow',),
             ('open',), (LD, None, None, _arg(1)), (JSET, 'deny', None, WRITE_FLAGS), ('allow',),
             ('openat',), (LD, None, None, _arg(2)), (JSET, 'deny', None, WRITE_FLAGS), ('allow',),
             ('ioctl',), (LD, None, None, _arg(1)), *[(JEQ, 'allow_late', None, n) for n in IOCTL_ALLOWED],
             ('eperm',),
             ('fcntl',), (LD, None, None, _arg(1)), *[(JEQ, 'allow_late', None, n) for n in FCNTL_ALLOWED],
             ('eperm',),
             # setpgid: pid 0 is this process; a pid_t is the low half.
             ('own_pid',), (LD, None, None, _arg(0)), (JEQ, 'allow_late', None, 0), ('eperm',),
             # prlimit64: this process (pid 0), and no new limit (a null pointer, both halves 0): reading only.
             ('prlimit',), (LD, None, None, _arg(0)), (JEQ, None, 'eperm_late', 0),
             (LD, None, None, _arg(2)), (JEQ, None, 'eperm_late', 0),
             (LD, None, None, _arg(2) + 4), (JEQ, 'allow_late', None, 0), ('eperm_late',), ('eperm',),
             ('allow_late',), ('allow',), ('deny',), ('eperm',), ('enosys',), ('enosys_ret',)]
    # Resolve: a one-element tuple is a label (or, for the return names, the return itself).
    returns = {'kill': SECCOMP_RET_KILL_PROCESS, 'allow': SECCOMP_RET_ALLOW,
               'eperm': SECCOMP_RET_ERRNO | errno.EPERM, 'enosys_ret': SECCOMP_RET_ERRNO | errno.ENOSYS}
    out, labels = [], {}
    for item in code:
        if len(item) == 1 and item[0] in returns:
            out.append((RET, None, None, returns[item[0]]))
        elif len(item) == 1:
            labels[item[0]] = len(out)
        else:
            out.append(item)
    resolved = []
    for here, (op, true, false, value) in enumerate(out):
        jumps = []
        for target in (true, false):
            distance = 0 if target is None else labels[target] - here - 1
            if not 0 <= distance <= 255:
                raise ValueError('seccomp jump out of range')
            jumps.append(distance)
        resolved.append((op, jumps[0], jumps[1], value))
    return resolved


def encode(instructions):
    return b''.join(struct.pack('=HBBI', op, true, false, value) for op, true, false, value in instructions)


def supported():
    return (sys.platform == 'linux' and platform.machine() in ('x86_64', 'AMD64') and struct.calcsize('P') == 8
            and resource is not None)


def _status_line(name):
    try:
        with open('/proc/self/status', encoding='ascii', errors='replace') as stream:
            for line in stream:
                key, _, value = line.partition(':')
                if key == name:
                    return value.strip()
    except OSError:
        return None
    return None


def apply():
    """Install the filter on this process and all its threads. {'mechanism', 'state'[, 'denies']}: 'applied' once
    the kernel reports it in force, 'unavailable' where it is not supported, 'failed' where the kernel refused."""
    if not supported():
        return dict(mechanism=MECHANISM, state='unavailable')
    raw = encode(program())
    buffer = ctypes.create_string_buffer(raw, len(raw))

    class Program(ctypes.Structure):
        _fields_ = [('len', ctypes.c_ushort), ('filter', ctypes.c_void_p)]

    prog = Program(len(raw) // 8, ctypes.cast(buffer, ctypes.c_void_p))
    libc = ctypes.CDLL(None, use_errno=True)
    libc.prctl.restype = ctypes.c_int
    libc.syscall.restype = ctypes.c_long
    # No core file and no crash handler: not dumpable, and a core-file limit of 1 that cannot be changed. Where the
    # hard limit is already 0 (an account may not raise it), 0: no core file either way.
    try:
        core = CORE_LIMIT if resource.getrlimit(resource.RLIMIT_CORE)[1] != 0 else (0, 0)
        resource.setrlimit(resource.RLIMIT_CORE, core)
    except (OSError, ValueError):
        return dict(mechanism=MECHANISM, state='failed')
    if libc.prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0 or libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        return dict(mechanism=MECHANISM, state='failed')
    # TSYNC: every thread of the process, or none (a thread that cannot be synchronized is named instead of 0).
    if libc.syscall(SYS_SECCOMP, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC, ctypes.byref(prog)) != 0:
        return dict(mechanism=MECHANISM, state='failed')
    if _status_line('Seccomp') != '2' or _status_line('NoNewPrivs') != '1':
        return dict(mechanism=MECHANISM, state='failed')
    if libc.prctl(PR_GET_DUMPABLE, 0, 0, 0, 0) != 0 or resource.getrlimit(resource.RLIMIT_CORE) != core:
        return dict(mechanism=MECHANISM, state='failed')
    return dict(mechanism=MECHANISM, state='applied', denies=list(DENIED_EFFECTS))
