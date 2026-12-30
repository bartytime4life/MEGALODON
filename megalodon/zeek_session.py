"""Explicit Linux-only session. No automatic restart, packet file or permission grant."""
from __future__ import annotations

import os
from pathlib import Path
import re
import secrets
import selectors
import signal
import struct
import subprocess
import sys
import tempfile
from threading import Event, Lock, Thread
import time

from . import execution_boundary
from .local_install import _owned_directory
from .managed_capture import (MAX_DIAGNOSTIC_BYTES, MAX_PACKETS, MAX_SECONDS,
                              _permission_denied, _signal_group, drop_summary, now)
from .support_sensors import zeek_binary
from .tool_locations import trusted_executable
from .zeek_projection import POLICY, Projection


def scope(interface, seconds, packets):
    from .support_config import valid_interface
    valid_interface(interface)
    if (interface == 'any' or interface.isdigit() or interface.startswith('-')
            or type(seconds) is not int or seconds not in (60, 300, MAX_SECONDS)
            or type(packets) is not int or not 1 <= packets <= MAX_PACKETS):
        raise ValueError('Choose a local interface, duration and finite packet limit.')


def _readiness(home):
    if sys.platform != 'linux' or not os.getuid() or os.getuid() != os.geteuid():
        return 'linux', None
    try:
        binary = zeek_binary(home)
        if (not binary or not Path(binary).is_absolute() or Path(binary).parent.name != 'bin'
                or not trusted_executable(str(Path(binary).parent), 'zeek')):
            return 'zeek', None
        if not all(trusted_executable('/usr/bin', name) for name in ('bwrap','prlimit')):
            return 'sandbox', None
        if not trusted_executable('/usr/bin', 'dumpcap'):
            return 'permission', None
        # Presence of the effective file capability is only a prerequisite.
        # A session can still encounter a denial from the kernel.
        cap = os.getxattr('/usr/bin/dumpcap', 'security.capability', follow_symlinks=False)
        if len(cap) not in (20, 24) or not cap[0] & 1 or not int.from_bytes(cap[4:8], 'little') & (1 << 13):
            return 'permission', None
        return 'available', binary
    except OSError:
        return 'permission', None


def _decoder(binary, script):
    # Only expose system dependencies and Zeek's own installation trees.
    # The decoder has no host network and no writable host mounts.
    prefix = Path(binary).parent.parent
    mounts = []
    if prefix != Path('/usr'):
        for path in (Path(binary), prefix/'lib', prefix/'share/zeek'):
            if path.is_symlink() or not path.exists():
                raise ValueError
            mounts += ['--ro-bind', str(path), str(path)]
    return ['/usr/bin/prlimit', '--as=2147483648', '--core=0', '--fsize=1048576',
            '--cpu=905', '--', '/usr/bin/bwrap', '--unshare-all', '--unshare-user', '--die-with-parent',
            '--disable-userns', '--assert-userns-disabled', '--cap-drop', 'ALL',
            '--ro-bind', '/usr', '/usr', '--symlink', 'usr/lib', '/lib',
            '--symlink', 'usr/lib64', '/lib64', *mounts,
            '--proc', '/proc', '--dev', '/dev', '--size', '2097152', '--tmpfs', '/work',
            '--ro-bind', str(script), '/policy.zeek', '--chdir', '/work',
            '--setenv', 'HOME', '/work', '--', binary, '-r', '-', '/policy.zeek']


def _capture(interface, seconds, packets):
    return ['/usr/bin/dumpcap', '-i', interface, '-p', '-s', '0', '-q',
            '-a', f'duration:{seconds}', '-c', str(packets), '-P', '-w', '-']


def _cleanup(processes):
    failed = False
    for process in reversed(processes):
        try:
            if process.poll() is None:
                _signal_group(process, signal.SIGKILL)
        except OSError:
            failed = True
    for process in processes:
        for stream in (process.stdout, process.stderr):
            if stream is not None:
                stream.close()
        try:
            process.wait(timeout=1)
        except (OSError, subprocess.TimeoutExpired):
            failed = True
    if failed:
        raise RuntimeError('Check session cleanup.')


class _AccessDenied(PermissionError):
    pass


class ZeekSession:
    def __init__(self, home):
        self.home = Path(home)
        self._lock = Lock()
        self._thread = None
        self._stop = Event()
        self._closed = self._cleanup_failed = False
        self._state = dict(state='idle', session=None)
        self._clock = None

    def snapshot(self):
        readiness, _ = _readiness(self.home)
        with self._lock:
            value = dict(self._state)
            if self._clock is not None:
                value['elapsed'] = int(time.monotonic() - self._clock)
        return dict(value, readiness=readiness, dns_names=False)

    def _update(self, **values):
        with self._lock:
            self._state.update(values)

    def start(self, interface, seconds, packets, evidence):
        execution_boundary.require_effects_allowed()
        scope(interface, seconds, packets)
        readiness, binary = _readiness(self.home)
        if readiness != 'available':
            raise ValueError('Check Zeek requirements.')
        with self._lock:
            if self._closed or (self._thread and self._thread.is_alive()):
                raise ValueError('A session is running or cleanup needs review.')
            self._stop.clear()
            self._clock = time.monotonic()
            session = secrets.token_hex(16)
            self._state = dict(state='starting', session=session, interface=interface, seconds=seconds,
                               limit=packets, started=now(), rows=0, packets=None, stored=0, drops=None)
            self._thread = Thread(target=self._run, args=(session, interface, seconds, packets, binary, evidence),
                                  daemon=True, name='megalodon-zeek-session')
            try:
                self._thread.start()
            except RuntimeError:
                self._state.update(state='failed', finished=now())
                self._clock = None
                self._thread = None
                raise ValueError('Cannot start session.') from None

    def stop(self, session):
        if type(session) is not str or not re.fullmatch('[0-9a-f]{32}', session):
            raise ValueError('Select a session.')
        with self._lock:
            if session != self._state['session']:
                raise ValueError('Session changed.')
            if self._thread and self._thread.is_alive() and self._clock is not None:
                self._state.update(state='stopping')
                self._stop.set()

    def close(self):
        with self._lock:
            self._closed = True
            self._stop.set()
            worker = self._thread
        if worker:
            worker.join(3)

    def _admit(self):
        execution_boundary.require_effects_allowed()
        if self._stop.is_set():
            raise InterruptedError

    def _run(self, session, interface, seconds, limit, binary, evidence):
        result = 'failed'
        try:
            self._admit()
            root = self.home/'.local/share/megalodon/support/sensor-samples'
            _owned_directory(root, private=True)
            with tempfile.TemporaryDirectory(prefix='zeek-', dir=root) as directory:
                script = Path(directory)/'session.zeek'
                script.write_text(POLICY, encoding='ascii')
                scope(interface, seconds, limit)
                if _readiness(self.home) != ('available', binary):
                    raise ValueError
                projection = Projection(session, time.time(), limit)
                drops = self._observe(directory, _decoder(binary, script),
                                      _capture(interface, seconds, limit), projection, interface, seconds)
                self._admit()
                summary = projection.finish(time.time())
                self._update(**summary, drops=drops, producer=projection.producer)
            result = 'memory'
            if evidence is not None and evidence.enabled:
                result = 'storage_error'
                for offset in range(0, len(projection.rows), 256):
                    self._admit()
                    records = projection.rows[offset:offset+256]
                    for record in records:
                        record['data']['interface'] = interface
                    # Session rows can overlap a primary flow source. Keep them
                    # out of detector input and the primary traffic counters.
                    if evidence.append_records('sensor_logs', records) != len(records):
                        raise ValueError
                    self._update(stored=offset+len(records))
                result = 'complete'
        except _AccessDenied:
            result = 'permission' if result == 'failed' else result
        except Exception:
            # No child output, paths, input values or parser errors reach the HUD.
            if result != 'storage_error':
                result = 'failed'
        finally:
            with self._lock:
                if self._cleanup_failed:
                    result = 'cleanup_error'
                elif self._stop.is_set():
                    result = 'stopped'
                self._state.update(state=result, finished=now(), elapsed=int(time.monotonic()-self._clock))
                self._clock = None

    def _preflight(self, decoder, options):
        """Require the sandbox and pinned policy to accept an empty stream first."""
        self._admit()
        # Classic little-endian pcap global header, Ethernet, no frame records.
        header = struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
        probe = Projection('0'*32, time.time(), 0)
        deadline = time.monotonic() + 5
        child = subprocess.Popen(decoder, stdin=subprocess.PIPE, **options)
        try:
            with child.stdin as stream:
                stream.write(header)
            with selectors.DefaultSelector() as selector:
                selector.register(child.stdout, selectors.EVENT_READ)
                selector.register(child.stderr, selectors.EVENT_READ)
                while selector.get_map() or child.poll() is None:
                    self._admit()
                    if time.monotonic() >= deadline:
                        raise TimeoutError
                    for key, _ in selector.select(.05):
                        chunk = os.read(key.fd, 1024)
                        if not chunk:
                            selector.unregister(key.fd)
                        elif key.fileobj is child.stderr or probe.size + len(chunk) > 1024:
                            raise ValueError
                        else:
                            probe.feed(chunk)
            if child.returncode or probe.rows or probe.packets != 0:
                raise ValueError
            probe.finish(time.time())
            return probe.producer
        finally:
            try:
                _cleanup([child])
            except RuntimeError:
                with self._lock:
                    self._closed = self._cleanup_failed = True
                raise

    def _observe(self, directory, decoder, capture, projection, interface, seconds):
        self._admit()
        processes = []
        options = dict(cwd=directory, env={'PATH':'/usr/bin:/bin', 'HOME':directory, 'LC_ALL':'C'},
                       start_new_session=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                       close_fds=True, umask=0o077)
        expected_producer = self._preflight(decoder, options)
        self._admit()
        deadline = self._clock + seconds
        diagnostics = bytearray()
        warnings = 0
        try:
            reader, writer = os.pipe()
            try:
                zeek = subprocess.Popen(decoder, stdin=reader, **options)
                processes.append(zeek)
                self._admit()
                try:
                    helper = subprocess.Popen(capture, stdin=subprocess.DEVNULL, **dict(options, stdout=writer))
                except PermissionError:
                    raise _AccessDenied from None
                processes.append(helper)
            finally:
                os.close(reader)
                os.close(writer)
            with self._lock:
                if not self._stop.is_set():
                    self._state.update(state='running')
            with selectors.DefaultSelector() as selector:
                for stream in (zeek.stdout, zeek.stderr, helper.stderr):
                    selector.register(stream, selectors.EVENT_READ)
                expired = False
                while selector.get_map() or any(p.poll() is None for p in processes):
                    self._admit()
                    tick = time.monotonic()
                    if tick >= deadline and not expired:
                        expired = True
                        if helper.poll() is None:
                            _signal_group(helper, signal.SIGINT)
                    if tick >= deadline + 5 or (tick >= deadline + 1 and helper.poll() is None):
                        raise TimeoutError
                    for key, _ in selector.select(.1):
                        chunk = os.read(key.fd, 65536)
                        if not chunk:
                            selector.unregister(key.fd)
                        elif key.fileobj is zeek.stdout:
                            projection.feed(chunk)
                            if projection.producer and projection.producer != expected_producer:
                                raise ValueError
                            self._update(rows=len(projection.rows), packets=projection.packets)
                        elif key.fileobj is helper.stderr:
                            diagnostics.extend(chunk)
                        else:
                            warnings += len(chunk)
                        if warnings + len(diagnostics) > MAX_DIAGNOSTIC_BYTES:
                            raise ValueError
                    if helper.poll() not in (None, 0) and _permission_denied(diagnostics):
                        raise _AccessDenied
                    if zeek.poll() not in (None, 0):
                        raise ValueError
                if helper.returncode or zeek.returncode:
                    raise ValueError
            summary = drop_summary(diagnostics, interface=interface)
            return summary[1] if summary else None
        finally:
            try:
                _cleanup(processes)
            except RuntimeError:
                with self._lock:
                    self._closed = self._cleanup_failed = True
                raise
