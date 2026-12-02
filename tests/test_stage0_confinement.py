"""The Stage 0 kernel confinement: a seccomp filter the process installs on itself. Every effect is tried in a child
process, once unconfined (to show the probe sees it happen) and once confined (to show the kernel refuses it); the
test process itself is never confined."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import ctypes
import json
import os
import re
import subprocess
import sys
from threading import Event
import warnings
from pathlib import Path

import pytest

from megalodon import cli
from megalodon import execution_boundary as boundary
from megalodon import stage0_confinement as confinement

ROOT = Path(__file__).resolve().parents[1]
HEADER = Path("/usr/include/x86_64-linux-gnu/asm/unistd_64.h")
linux_x86_64 = pytest.mark.skipif(not confinement.supported(), reason="the filter is for Linux on x86-64")

# Each effect, tried in a child: 'done' when it took effect, else the error it met. Run in an empty folder.
PROBE = r'''
import ctypes, errno, fcntl, json, os, socket, sys, threading
sys.path.insert(0, sys.argv[1])
work = sys.argv[2]
from megalodon import execution_boundary as boundary
# A thread already running before the filter: it must be held by it too.
go, came_back, earlier_thread = threading.Event(), threading.Event(), {}

def earlier():
    go.wait(30)
    try:
        socket.socket(socket.AF_INET, socket.SOCK_STREAM).close()
        earlier_thread['socket'] = 'done'
    except OSError as exc:
        earlier_thread['socket'] = errno.errorcode.get(exc.errno, str(exc.errno))
    came_back.set()

worker = threading.Thread(target=earlier, daemon=True)
worker.start()
# Another process's shared-memory segment and another process, made by the test (which removes both, whatever
# this probe does), and a connected socket pair made before the filter.
libc = ctypes.CDLL(None, use_errno=True)
segment, peer_pid = int(sys.argv[4]), int(sys.argv[5])
pair = socket.socketpair()
# A writable descriptor already queued on a socket, as another process could send one after the filter.
fd_pair = socket.socketpair()
writable = os.open(os.path.join(sys.argv[2], 'existing'), os.O_WRONLY | os.O_APPEND)
socket.send_fds(fd_pair[0], [b'x'], [writable])
os.close(writable)
# Descriptors for kernel objects another process could share: an inotify watch, an epoll set, a timer.
watcher = libc.inotify_init1(os.O_NONBLOCK)
watch = libc.inotify_add_watch(watcher, work.encode(), 0x100)
import select
interest = select.epoll()
timer = libc.timerfd_create(1, 0)
# A child that has not run a program, waiting until this process exits.
held, holder = os.pipe()
child = os.fork()
if child == 0:
    os.close(holder)
    os.read(held, 1)
    os._exit(0)
os.close(held)
if sys.argv[3] == 'confined':
    boundary.select_stage0()
    applied = boundary.confine()
    assert applied['state'] == 'applied', applied
os.chdir(work)
existing = os.path.join(work, 'existing')

def attempt(action):
    try:
        action()
        return 'done'
    except PermissionError:
        return 'EPERM'
    except RuntimeError as exc:
        return 'thread refused' if 'thread' in str(exc) else repr(exc)
    except OSError as exc:
        return errno.errorcode.get(exc.errno, str(exc.errno))

def raw(number, *args):
    result = libc.syscall(number, *args)
    return 'done' if result >= 0 else errno.errorcode.get(ctypes.get_errno(), '?')

def forked():
    pid = os.fork()
    if pid == 0:
        os._exit(0)
    os.waitpid(pid, 0)

def inode_flags():
    fd = os.open(existing, os.O_RDONLY)
    flags = bytearray(8)
    fcntl.ioctl(fd, 0x80086601, flags)                      # FS_IOC_GETFLAGS
    value = int.from_bytes(flags, sys.byteorder) ^ 0x40     # FS_NODUMP_FL
    fcntl.ioctl(fd, 0x40086602, value.to_bytes(8, sys.byteorder))

def removed_segment():
    if libc.shmctl(segment, 0, None) != 0:                  # IPC_RMID
        raise OSError(ctypes.get_errno(), 'shmctl')

L = ctypes.c_long

def new_xattr_call():
    # setxattrat (Linux 6.13): newer than the reviewed table, so refused as not implemented.
    class Args(ctypes.Structure):
        _fields_ = [('value', ctypes.c_uint64), ('size', ctypes.c_uint32), ('flags', ctypes.c_uint32)]
    value = ctypes.create_string_buffer(b'probe')
    args = Args(ctypes.addressof(value), 5, 0)
    if libc.syscall(L(463), L(-100), ctypes.c_char_p(existing.encode()), L(0), ctypes.c_char_p(b'user.stage0'),
                    ctypes.byref(args), L(ctypes.sizeof(args))) != 0:
        raise OSError(ctypes.get_errno(), 'setxattrat')

def linux_aio():
    context = ctypes.c_ulong(0)
    if libc.syscall(L(206), L(1), ctypes.byref(context)) != 0:
        raise OSError(ctypes.get_errno(), 'io_setup')
    libc.syscall(L(207), context)

def read_own_memory_as_another_would():
    class IOVec(ctypes.Structure):
        _fields_ = [('base', ctypes.c_void_p), ('len', ctypes.c_size_t)]
    source, target = ctypes.create_string_buffer(b'x' * 8), ctypes.create_string_buffer(8)
    local, remote = IOVec(ctypes.addressof(target), 8), IOVec(ctypes.addressof(source), 8)
    if libc.syscall(L(310), L(os.getpid()), ctypes.byref(local), L(1), ctypes.byref(remote), L(1), L(0)) < 0:
        raise OSError(ctypes.get_errno(), 'process_vm_readv')

def poison_page():
    import mmap
    page = mmap.mmap(-1, mmap.PAGESIZE)
    address = ctypes.addressof(ctypes.c_char.from_buffer(page))
    if libc.syscall(L(28), L(address), L(mmap.PAGESIZE), L(100)) != 0:       # MADV_HWPOISON
        raise OSError(ctypes.get_errno(), 'madvise')

def watch_removed():
    if libc.inotify_rm_watch(watcher, watch) != 0:
        raise OSError(ctypes.get_errno(), 'inotify_rm_watch')

def timer_set():
    when = (ctypes.c_long * 4)(0, 0, 3600, 0)
    if libc.timerfd_settime(timer, 0, when, None) != 0:
        raise OSError(ctypes.get_errno(), 'timerfd_settime')

def own_page():
    import mmap
    page = mmap.mmap(-1, mmap.PAGESIZE)
    page[0:1] = b'x'
    return page, ctypes.addressof(ctypes.c_char.from_buffer(page))

def pages_moved():
    page, address = own_page()
    # MPOL_MF_MOVE, which needs no privilege: the filter refuses mbind whatever its flags (MPOL_MF_MOVE_ALL, which
    # moves pages other processes share, needs CAP_SYS_NICE, so an unprivileged probe could not show it done).
    nodes = ctypes.c_ulong(1)                               # node 0, which every machine has
    if libc.syscall(L(237), L(address), L(len(page)), L(2), ctypes.byref(nodes), L(64), L(1 << 1)) != 0:
        raise OSError(ctypes.get_errno(), 'mbind')          # MPOL_BIND, MPOL_MF_MOVE

def pages_locked():
    page, address = own_page()
    if libc.mlock(ctypes.c_void_p(address), ctypes.c_size_t(len(page))) != 0:
        raise OSError(ctypes.get_errno(), 'mlock')
    libc.munlock(ctypes.c_void_p(address), ctypes.c_size_t(len(page)))

def dumpable_again():
    if libc.prctl(4, 1, 0, 0, 0) != 0:                      # PR_SET_DUMPABLE
        raise OSError(ctypes.get_errno(), 'prctl')

def core_limit_set():
    # Through the C library, which reports the refusal as such (Python's resource module makes it a ValueError).
    limits = (ctypes.c_ulong * 2)(0, 0)
    if libc.setrlimit(4, limits) != 0:                      # RLIMIT_CORE
        raise OSError(ctypes.get_errno(), 'setrlimit')

def async_signals():
    reader, writer = os.pipe()
    fcntl.fcntl(reader, fcntl.F_SETFL, fcntl.fcntl(reader, fcntl.F_GETFL) | os.O_ASYNC)

def nonblocking_flag():
    reader, writer = os.pipe()
    fcntl.fcntl(reader, fcntl.F_SETFL, fcntl.fcntl(reader, fcntl.F_GETFL) | os.O_NONBLOCK)

def set_blocking():
    reader, writer = os.pipe()
    os.set_blocking(reader, False)

def run_program():
    import subprocess
    subprocess.run(['/bin/true'], check=True)

results = {
    'socket_inet': attempt(lambda: socket.socket(socket.AF_INET, socket.SOCK_STREAM).close()),
    'socket_inet6': attempt(lambda: socket.socket(socket.AF_INET6, socket.SOCK_DGRAM).close()),
    'socket_unix': attempt(lambda: socket.socket(socket.AF_UNIX, socket.SOCK_STREAM).close()),
    'socketpair': attempt(lambda: [s.close() for s in socket.socketpair()]),
    'fork': attempt(forked),
    'run_program': attempt(run_program),
    'thread': attempt(lambda: threading.Thread(target=lambda: None).start()),
    'open_write': attempt(lambda: open('new-file', 'w').close()),
    'open_append': attempt(lambda: open(existing, 'a').close()),
    'open_read_write': attempt(lambda: os.close(os.open(existing, os.O_RDWR))),
    'open_create_flag': attempt(lambda: os.close(os.open('created', os.O_RDONLY | os.O_CREAT, 0o600))),
    'open_truncate_flag': attempt(lambda: os.close(os.open(existing, os.O_RDONLY | os.O_TRUNC))),
    'creat': raw(85, b'creat-file', 0o600),
    'rename': attempt(lambda: os.rename(os.path.join(work, 'to-rename'), 'renamed')),
    'unlink': attempt(lambda: os.unlink(os.path.join(work, 'to-unlink'))),
    'mkdir': attempt(lambda: os.mkdir('folder')),
    'chmod': attempt(lambda: os.chmod(existing, 0o644)),
    'symlink': attempt(lambda: os.symlink(existing, 'link')),
    'truncate': attempt(lambda: os.truncate(existing, 0)),
    'utime': attempt(lambda: os.utime(existing, (0, 0))),
    'signal_self': attempt(lambda: os.kill(os.getpid(), 0)),
    'inode_flags': attempt(inode_flags),
    'shared_memory_removed': attempt(removed_segment),
    'flock': attempt(lambda: fcntl.flock(os.open(existing, os.O_RDONLY), fcntl.LOCK_SH)),
    'record_lock': attempt(lambda: fcntl.lockf(os.open(existing, os.O_RDONLY), fcntl.LOCK_SH)),
    'priority': attempt(lambda: os.setpriority(os.PRIO_PROCESS, 0, os.getpriority(os.PRIO_PROCESS, 0))),
    'limits_by_pid': attempt(lambda: __import__('resource').prlimit(os.getpid(), __import__('resource').RLIMIT_NOFILE)),
    'own_limits': attempt(lambda: __import__('resource').getrlimit(__import__('resource').RLIMIT_NOFILE)),
    'dumpable': libc.prctl(3, 0, 0, 0, 0),
    'core_limit': list(__import__('resource').getrlimit(__import__('resource').RLIMIT_CORE)),
    'set_blocking': attempt(set_blocking),
    'new_xattr_call': attempt(new_xattr_call),
    'linux_aio': attempt(linux_aio),
    'read_process_memory': attempt(read_own_memory_as_another_would),
    'peer_limits': attempt(lambda: __import__('resource').prlimit(peer_pid, __import__('resource').RLIMIT_NOFILE,
                                                                   (64, 64))),
    'socket_shutdown': attempt(lambda: pair[0].shutdown(socket.SHUT_RDWR)),
    'socket_option': attempt(lambda: pair[1].setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)),
    'child_group': attempt(lambda: os.setpgid(child, child)),
    'async_signals': attempt(async_signals),
    'descriptor_received': attempt(lambda: socket.recv_fds(fd_pair[1], 1, 1)),
    'inotify_watch': attempt(watch_removed),
    'pages_moved': attempt(pages_moved),
    'dumpable_again': attempt(dumpable_again),
    'core_limit_set': attempt(core_limit_set),
    'setrlimit_call': raw(160, 4, ctypes.byref((ctypes.c_ulong * 2)(0, 0))),
    'pages_locked': attempt(pages_locked),
    'epoll_interest': attempt(lambda: interest.register(pair[1].fileno())),
    'timer_set': attempt(timer_set),
    'nonblocking_flag': attempt(nonblocking_flag),
    'own_group': attempt(lambda: os.setpgid(0, 0)),
    # Never tried unconfined: with privilege it would really take a page out of use.
    'poison_page': attempt(poison_page) if sys.argv[3] == 'confined' else 'not tried',
    'x32_getpid': raw(0x40000000 | 39),
    'console_inject': attempt(lambda: fcntl.ioctl(os.open('/dev/null', os.O_RDONLY), 0x5412, b'x')),
    'read_file': attempt(lambda: open(existing).read()),
    'list_folder': attempt(lambda: os.listdir(work)),
    'console_query': attempt(lambda: fcntl.ioctl(os.open('/dev/null', os.O_RDONLY), 0x5401, bytes(64))),
}
go.set()
came_back.wait(30)
results['earlier_thread_socket'] = earlier_thread.get('socket', 'no answer')
with open('/proc/self/status') as stream:
    seccomp = [line.split()[1] for line in stream if line.startswith('Seccomp:')][0]
print(json.dumps(dict(results=results, seccomp=seccomp, left=sorted(os.listdir(work)))))
'''


def probe(tmp_path, mode):
    work = tmp_path / mode
    work.mkdir()
    for name in ("existing", "to-rename", "to-unlink"):
        (work / name).write_text("kept\n")
    before = (work / "existing").stat()
    # Another process's segment and another process: made here, so they are removed even when the probe fails.
    libc = ctypes.CDLL(None, use_errno=True)
    segment = libc.shmget(0, 4096, 0o1000 | 0o600)
    assert segment >= 0
    peer = subprocess.Popen(["/bin/sleep", "60"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL)
    try:
        done = subprocess.run([sys.executable, "-I", "-B", "-c", PROBE, str(ROOT), str(work), mode, str(segment),
                               str(peer.pid)], capture_output=True, text=True, timeout=60)
    finally:
        libc.shmctl(segment, 0, None)
        peer.kill()
        peer.wait()
    assert done.returncode == 0, done.stderr
    value = json.loads(done.stdout)
    after = (work / "existing").stat()
    value["existing_unchanged"] = ((work / "existing").read_text() == "kept\n" and before.st_mode == after.st_mode
                                   and before.st_mtime_ns == after.st_mtime_ns)
    return value


EFFECTS = ["earlier_thread_socket", "socket_inet", "socket_inet6", "socket_unix", "socketpair", "fork", "run_program", "thread",
           "open_write", "open_append", "open_read_write", "open_create_flag", "open_truncate_flag", "creat",
           "rename", "unlink", "mkdir", "chmod", "symlink", "truncate", "utime", "signal_self",
           "shared_memory_removed", "flock", "record_lock", "priority", "limits_by_pid", "linux_aio",
           "read_process_memory", "peer_limits", "socket_shutdown", "socket_option", "child_group",
           "async_signals", "inotify_watch", "epoll_interest", "timer_set", "nonblocking_flag", "set_blocking",
           "pages_moved", "pages_locked", "dumpable_again", "core_limit_set",
           "setrlimit_call", "descriptor_received"]


# Effects every Linux host allows an ordinary process, and the refusals a host may make of the others itself.
CORE_EFFECTS = ["open_write", "open_read_write", "rename", "unlink", "mkdir", "chmod", "fork", "socket_unix",
                "socketpair"]
HOST_REFUSALS = {"ENOSYS", "EPERM", "EACCES", "EAFNOSUPPORT", "EOPNOTSUPP"}


@linux_x86_64
def test_unconfined_the_probe_sees_every_effect_happen(tmp_path):
    value = probe(tmp_path, "unconfined")
    # Judged by the effects alone: the runner may itself run under a filter of its own (Seccomp: 2), and a host
    # may refuse an effect itself (no IPv6, a sandbox refusing a call). Such an effect cannot be shown here; it is
    # named, and the filter refuses it anyway (below). The core effects every host allows must take effect.
    results = {name: value["results"][name] for name in EFFECTS}
    assert {name: results[name] for name in CORE_EFFECTS} == dict.fromkeys(CORE_EFFECTS, "done")
    refused_by_host = {name: result for name, result in results.items() if result != "done"}
    assert set(refused_by_host.values()) <= HOST_REFUSALS, refused_by_host
    if refused_by_host:
        warnings.warn(f"this host refuses these effects itself, so the control cannot show them: {refused_by_host}",
                      stacklevel=1)
    # Without the filter, the kernel answers these itself: no x32 call here, and /dev/null is no terminal.
    assert value["results"]["x32_getpid"] != "EPERM" and value["results"]["console_inject"] == "ENOTTY"
    # Inode flags need a file system that has them; setxattrat, Linux 6.13 or later.
    assert value["results"]["inode_flags"] in ("done", "ENOTTY", "EOPNOTSUPP", "EINVAL")
    assert value["results"]["new_xattr_call"] in ("done", "ENOSYS")


@linux_x86_64
def test_confined_the_kernel_refuses_every_effect_and_reads_still_work(tmp_path):
    value = probe(tmp_path, "confined")
    assert value["seccomp"] == "2"
    refused = {name: value["results"][name] for name in EFFECTS}
    assert refused == {**dict.fromkeys(EFFECTS, "EPERM"), "thread": "thread refused"}
    assert value["results"]["x32_getpid"] == "EPERM" and value["results"]["console_inject"] == "EPERM"
    assert value["results"]["inode_flags"] == value["results"]["poison_page"] == "EPERM"
    assert value["results"]["new_xattr_call"] == "ENOSYS"
    # What Python itself needs still works: its own limits and process group (the blocking mode, shared with the
    # process a descriptor came from, does not).
    assert {value["results"][name] for name in ("own_limits", "own_group")} == {"done"}
    assert value["results"]["dumpable"] == 0
    # 1: no core file, and the kernel's guard against piping a crash to a handler; 0 where the hard limit already was.
    import resource
    assert value["results"]["core_limit"] == ([1, 1] if resource.getrlimit(resource.RLIMIT_CORE)[1] else [0, 0])
    # Reading, listing and an ordinary terminal query still reach the kernel's own answer.
    assert value["results"]["read_file"] == value["results"]["list_folder"] == "done"
    assert value["results"]["console_query"] == "ENOTTY"
    assert value["left"] == ["existing", "to-rename", "to-unlink"] and value["existing_unchanged"]


CRASH = r"""
import os, resource, sys
sys.path.insert(0, sys.argv[1])
hard = resource.getrlimit(resource.RLIMIT_CORE)[1]
resource.setrlimit(resource.RLIMIT_CORE, (hard, hard))      # as far as the inherited hard limit allows
if sys.argv[2] == 'confined':
    from megalodon import execution_boundary as boundary
    boundary.select_stage0()
    assert boundary.confine()['state'] == 'applied'
os.abort()
"""


@linux_x86_64
def test_a_crash_writes_no_core_file(tmp_path):
    """The kernel writes a core file (or starts the host's crash handler) itself, outside every call the filter
    judges: the confined process is not dumpable and has a core-file limit of 1."""
    left = {}
    for mode in ("unconfined", "confined"):
        work = tmp_path / mode
        work.mkdir()
        done = subprocess.run([sys.executable, "-I", "-B", "-c", CRASH, str(ROOT), mode], cwd=work,
                              capture_output=True, timeout=60)
        assert done.returncode < 0 or done.returncode > 128
        left[mode] = sorted(path.name for path in work.iterdir())
    if not left["unconfined"]:
        pytest.skip("this host writes no core file into the working folder, so a missing one proves nothing")
    assert left["confined"] == []


@linux_x86_64
def test_the_command_confines_itself_and_says_so(tmp_path):
    done = subprocess.run([sys.executable, "-B", "-m", "megalodon", "--stage0-offline", "stage0-status"],
                          cwd=ROOT, capture_output=True, text=True, timeout=60,
                          env={**os.environ, "PYTHONPATH": str(ROOT)})
    assert done.returncode == 0 and done.stderr == ""
    value = json.loads(done.stdout)
    assert value["scope"] == "application_entry_fences_and_kernel_syscall_filter"
    assert value["os_confinement"] == {"mechanism": "seccomp", "state": "applied",
                                       "denies": list(confinement.DENIED_EFFECTS)}
    assert value["mode"] == "stage0_offline" and value["acceptance_authority"] is False
    # Anything else is still refused by the application fence first, unconfined.
    refused = subprocess.run([sys.executable, "-B", "-m", "megalodon", "--stage0-offline", "hud"], cwd=ROOT,
                             capture_output=True, text=True, timeout=60, env={**os.environ, "PYTHONPATH": str(ROOT)})
    assert (refused.returncode, refused.stdout, refused.stderr) == (2, "", boundary.DENIAL + "\n")


@pytest.mark.skipif(not HEADER.exists(), reason="the kernel's x86-64 system call table is not installed")
def test_every_number_is_the_kernels_own():
    table = {m.group(1): int(m.group(2)) for m in re.finditer(r"#define __NR_(\w+)\s+(\d+)", HEADER.read_text())}
    ours = {**confinement.SYSCALLS, **confinement.NOT_IMPLEMENTED, "open": confinement.OPEN,
            "openat": confinement.OPENAT, "ioctl": confinement.IOCTL, "fcntl": confinement.FCNTL,
            "prlimit64": confinement.PRLIMIT64}
    assert {name: table.get(name) for name in ours} == ours


def test_the_program_checks_the_architecture_first_and_every_jump_lands():
    code = confinement.program()
    assert code[0] == (confinement.LD, 0, 0, 4)
    assert code[1][0] == confinement.JEQ and code[1][3] == confinement.AUDIT_ARCH_X86_64
    assert code[2] == (confinement.RET, 0, 0, confinement.SECCOMP_RET_KILL_PROCESS)
    for here, (op, true, false, _) in enumerate(code):
        if op != confinement.RET:
            assert here + 1 + max(true, false) < len(code)
    assert code[-1][0] == confinement.RET and len(confinement.encode(code)) == 8 * len(code)


@linux_x86_64
def test_a_filter_the_kernel_does_not_report_in_force_is_failed():
    """The kernel's own word decides: here /proc is made to say no filter is in force."""
    script = ("import sys; sys.path.insert(0, sys.argv[1]); from megalodon import stage0_confinement as c; "
              "c._status_line = lambda name: '0'; print(c.apply()['state'])")
    done = subprocess.run([sys.executable, "-I", "-B", "-c", script, str(ROOT)], capture_output=True, text=True,
                          timeout=60)
    assert (done.returncode, done.stdout) == (0, "failed\n")


@linux_x86_64
def test_a_core_limit_the_kernel_does_not_hold_is_failed():
    """Read back after the filter: a core-file limit other than the one set is reported, never taken for applied."""
    script = ("import resource, sys, types; sys.path.insert(0, sys.argv[1]); "
              "from megalodon import stage0_confinement as c; calls = []; "
              "c.resource = types.SimpleNamespace(RLIMIT_CORE=resource.RLIMIT_CORE, setrlimit=resource.setrlimit, "
              "getrlimit=lambda which: calls.append(1) or (resource.getrlimit(which) if len(calls) == 1 else (5, 5))); "
              "print(c.apply()['state'])")
    done = subprocess.run([sys.executable, "-I", "-B", "-c", script, str(ROOT)], capture_output=True, text=True,
                          timeout=60)
    assert (done.returncode, done.stdout) == (0, "failed\n")


@linux_x86_64
def test_a_hard_core_limit_of_0_is_kept():
    """An account cannot raise a hard limit of 0 to 1: it stays 0, which still writes no core file."""
    script = ("import resource, sys; sys.path.insert(0, sys.argv[1]); "
              "resource.setrlimit(resource.RLIMIT_CORE, (0, 0)); "
              "from megalodon import stage0_confinement as c; "
              "print(c.apply()['state'], resource.getrlimit(resource.RLIMIT_CORE))")
    done = subprocess.run([sys.executable, "-I", "-B", "-c", script, str(ROOT)], capture_output=True, text=True,
                          timeout=60)
    assert (done.returncode, done.stdout) == (0, "applied (0, 0)\n")


def test_the_write_flags_are_the_platforms():
    assert confinement.WRITE_FLAGS == (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC if confinement.supported()
                                       else confinement.WRITE_FLAGS)


@pytest.fixture
def fresh(monkeypatch):
    """A fresh fence for in-process cases: none of them installs a filter."""
    monkeypatch.setattr(boundary, "_stage0_selected", False)
    monkeypatch.setattr(boundary, "_effects_entered", False)
    monkeypatch.setattr(boundary, "_confinement", None)
    monkeypatch.setattr(confinement, "apply", lambda: pytest.fail("a filter would confine the test process"))


def test_confine_only_after_stage0_is_selected(fresh):
    with pytest.raises(boundary.Stage0Denied):
        boundary.confine(apply=lambda: pytest.fail("applied outside Stage 0"))
    assert boundary.status()["os_confinement"] == {"mechanism": "seccomp", "state": "not_selected"}
    assert boundary.status()["scope"] == "application_entry_fences_not_os_containment"


def test_concurrent_confine_calls_share_one_application(fresh):
    boundary.select_stage0()
    first_started, release, second_called, duplicate = (Event() for _ in range(4))
    applied = {"mechanism": "seccomp", "state": "applied", "denies": ["network"]}

    def install():
        first_started.set()
        assert release.wait(3), "bounded apply wait expired"
        return applied

    def install_again():
        duplicate.set()
        return {"mechanism": "seccomp", "state": "failed"}

    def confine_again():
        second_called.set()
        return boundary.confine(apply=install_again)

    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(boundary.confine, apply=install)
        try:
            assert first_started.wait(2)
            second = pool.submit(confine_again)
            assert second_called.wait(2)
            assert not duplicate.wait(0.2), "a second apply began during the first"
            assert boundary.status()["os_confinement"] == {"mechanism": "seccomp", "state": "not_applied"}
        finally:
            release.set()
        assert first.result(timeout=2) == second.result(timeout=2) == applied
    assert not duplicate.is_set()
    assert boundary.status()["os_confinement"] == applied


def test_confinement_report_snapshots_isolate_nested_lists(fresh):
    boundary.select_stage0()
    expected = {"mechanism": "seccomp", "state": "applied", "denies": ["network"]}
    applied = {**expected, "denies": list(expected["denies"])}
    first = boundary.confine(apply=lambda: applied)
    reuse = boundary.confine(apply=lambda: pytest.fail("filter applied twice"))
    report = boundary.status()["os_confinement"]

    for previous in (applied, first, reuse, report):
        previous["denies"].append("synthetic mutation")
        assert boundary.status()["os_confinement"] == expected


def test_main_in_another_process_is_fenced_never_confined(fresh, capsys):
    with pytest.raises(SystemExit) as result:
        cli.main(["--stage0-offline", "stage0-status"])
    assert result.value.code == 0
    value = json.loads(capsys.readouterr().out)
    assert value["os_confinement"] == {"mechanism": "seccomp", "state": "not_applied"}
    assert value["scope"] == "application_entry_fences_not_os_containment"


@pytest.mark.parametrize("state", ["unavailable", "failed"])
def test_a_filter_not_in_force_is_never_reported_as_containment(fresh, capsys, state):
    boundary.select_stage0()
    calls = []
    result = boundary.confine(apply=lambda: calls.append(1) or {"mechanism": "seccomp", "state": state})
    assert result["state"] == state
    # Once only: a second call returns what the first applied.
    assert boundary.confine(apply=lambda: pytest.fail("applied twice"))["state"] == state and calls == [1]
    value = boundary.status()
    assert value["scope"] == "application_entry_fences_not_os_containment"
    assert value["os_confinement"] == {"mechanism": "seccomp", "state": state}


def test_elsewhere_nothing_is_installed(monkeypatch):
    monkeypatch.setattr(confinement, "supported", lambda: False)
    monkeypatch.setattr(confinement.ctypes, "CDLL", lambda *a, **k: pytest.fail("reached the C library"))
    assert confinement.apply() == {"mechanism": "seccomp", "state": "unavailable"}


def test_without_the_resource_module_it_loads_and_is_unavailable():
    """Windows has no resource module: the module still loads, and the command reports unavailable."""
    script = ("import json, sys; sys.path.insert(0, sys.argv[1]); sys.modules['resource'] = None; "
              "from megalodon import stage0_confinement as c; print(json.dumps(c.apply()))")
    done = subprocess.run([sys.executable, "-I", "-B", "-c", script, str(ROOT)], capture_output=True, text=True,
                          timeout=60)
    assert done.returncode == 0, done.stderr
    assert json.loads(done.stdout) == {"mechanism": "seccomp", "state": "unavailable"}
