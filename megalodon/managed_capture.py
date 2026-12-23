"""Owned, finite dumpcap -> TShark metadata sessions for the local HUD.

Raw frames cross anonymous pipes only. The existing strict fields parser and
JSONL validator feed the existing store and detectors; no new evidence schema.
"""
from __future__ import annotations
from dataclasses import replace
from datetime import datetime, timezone
import json
import os
import re
import selectors
import signal
import subprocess
from threading import Event, Lock, Thread
import time

from .capture import _jsonl_event
from .config import BlockingSettings
from .offline.dissection import popen_runner, restricted_protocols
from .offline.tshark import (LAN_FIELDS, TLS_FIELDS, fields as tshark_fields, lan_subset, parse_fields,
                              probe_fields, row_limit)
from .storage import Store, StorageCapacityError
from .buffered_recording import BufferedRecording
from .validation import ValidationError

MAX_PACKETS = 50000
MAX_SECONDS = 900
MAX_DIAGNOSTIC_BYTES = 8192
PERMISSION_MESSAGE = (
    'Capture permission required. In Setup → Configure local tools, choose '
    'Configure capture access and complete the administrator prompt on this '
    'computer, then retry capture. Accepted records remain available.'
)


def _permission_denied(raw):
    """Recognize fixed helper errors without publishing its untrusted stderr."""
    value = bytes(raw).lower()
    return any(marker in value for marker in (
        b'permission denied', b'operation not permitted',
        b"you don't have permission to capture", b'insufficient permissions',
    ))


# dumpcap's closing summary, printed even with -q: packets the interface
# received, then the total it, libpcap or the driver dropped.
_DROP_SUMMARY = re.compile(rb"Packets received/dropped on interface '([^'\r\n]{1,64})': ([0-9]{1,12})/([0-9]{1,12}) ")


def drop_summary(raw, *, interface=None):
    """(received, dropped) from dumpcap's closing line, or None when it printed none.

    Only the two counters are read; the rest of the helper's output stays unpublished.
    """
    found = _DROP_SUMMARY.findall(bytes(raw))
    if len(found) != 1:
        return None
    name, received, dropped = found[0]
    if interface is not None and name != interface.encode('ascii'):
        return None
    return int(received), int(dropped)


def _signal_group(process, sig):
    """Signal a helper's process group; a group that has already ended is not an error.

    Linux accepts a signal to a group whose exited leader is not yet reaped.
    macOS refuses it with EPERM when no member is left to signal (it still
    delivers to any live member), so reap the leader and treat it as gone.
    """
    try:
        os.killpg(process.pid, sig)
    except ProcessLookupError:
        pass
    except PermissionError:
        if process.poll() is None:
            raise


def now():
    return datetime.now(timezone.utc).isoformat(timespec='seconds').replace('+00:00', 'Z')


# The metadata-only default keeps 256 bytes of each packet. Opt-in name and
# fingerprint fields need the whole packet: a ClientHello is usually 500+ bytes
# and a long DNS query can exceed 256, and a cut packet yields no field at all.
# Bytes go only through the pipe to TShark; they are never written to disk.
SNAPLEN, ENRICHED_SNAPLEN = 256, 65535


def capture_commands(interface, dns_names=False, tls=(), lan=(), protocols=()):
    snaplen = ENRICHED_SNAPLEN if dns_names or tls or lan else SNAPLEN
    capture = ['/usr/bin/dumpcap', '-i', interface, '-p', '-s', str(snaplen), '-q',
               '-a', f'duration:{MAX_SECONDS}', '-c', str(MAX_PACKETS), '-P', '-w', '-']
    decode = ['/usr/bin/tshark', '-n', '-l', '-r', '-', '-T', 'fields',
              '-E', 'header=n', '-E', 'separator=/t', '-E', 'quote=n',
              '-E', 'occurrence=a', '-E', 'aggregator=,']
    for field in tshark_fields(dns_names, tls, lan):
        decode.extend(['-e', field])
    if protocols:
        # Only a restriction restricted_protocols has proved on this TShark.
        decode.extend(['--only-protocols', ','.join(protocols)])
    return capture, decode


class ManagedCapture:
    def __init__(self, settings, home, on_ready=None, *, popen=subprocess.Popen, connections=None):
        self.settings, self.home, self.on_ready, self.popen = settings, home, on_ready, popen
        self.connections = connections
        self.evidence = None
        self.flow_ingestor = None
        self._lock, self._stop = Lock(), Event()
        self._thread = None
        self._state = dict(state='idle', interface='', received=0, accepted=0, skipped=0,
                           timestamp_rejected=0,started_at=None, finished_at=None,
                           interface_received=None, dropped=None, dissection=None,
                           failure_reason=None, message='No HUD capture started.')

    def snapshot(self):
        with self._lock:
            return dict(self._state)

    def start(self, interface):
        from .support_config import valid_interface, ConfigBusy
        valid_interface(interface)
        with self._lock:
            if self._thread and self._thread.is_alive():
                raise ConfigBusy('A HUD capture is already running.')
            self._stop.clear()
            self._state.update(state='starting', interface=interface, received=0, accepted=0, skipped=0,timestamp_rejected=0,
                               started_at=now(), finished_at=None, failure_reason=None,
                               interface_received=None, dropped=None, dissection=None,
                               message='Opening the selected interface…')
            self._thread = Thread(target=self._run, args=(interface,), daemon=True, name='megalodon-managed-capture')
            self._thread.start()

    def stop(self):
        self._stop.set()
        thread = self._thread
        if thread:
            thread.join(8)
            if thread.is_alive():
                raise ValueError('Capture shutdown has not completed; check status again.')

    def _run(self, interface):
        managed = self.evidence is not None and self.evidence.enabled
        if managed and self.evidence.recording_mode=='connection_summaries':
            self._run_flows(interface)
            return
        processes = []
        run_id = None
        store = None
        service = None
        cap = None
        helper_error = bytearray()
        helper_denied = helper_failed = False
        reason, failure = 'source_exhausted', None
        try:
            if self.connections is not None:
                self.connections.begin(interface)
            # A separate analyzer HOME prevents personal scripts/configuration
            # from changing this fixed parser. No raw capture path is created.
            env = {'PATH':'/usr/bin:/bin', 'HOME':str(self.home), 'LC_ALL':'C',
                   'XDG_CONFIG_HOME':str(self.home / 'config')}
            store = (self.evidence.packet_writer(capture_interface=interface) if managed else
                     Store(self.settings.db_path, max_database_bytes=self.settings.storage.max_database_bytes))
            run_id = store.start_ingestion_run('jsonl')
            def recording_status(value):
                if self.evidence is not None:
                    with self.evidence.lock:self.evidence._recording = dict(value)
                with self._lock:
                    self._state.update(accepted=value['saved_records'],buffered=value['pending_records'],
                        buffered_bytes=value['pending_bytes'],oldest_pending_seconds=value['oldest_pending_seconds'],
                        write_failures=value['write_failures'],unconfirmed_records=value['unconfirmed_records'])
            service = BufferedRecording(replace(self.settings, blocking=BlockingSettings()), store,
                                        run_id=run_id,on_status=recording_status)
            if self.on_ready:
                self.on_ready()
            threat = getattr(self.settings, 'threat', None)
            dns_names = bool(getattr(threat, 'dns_names', False))
            tls = ()
            if getattr(threat, 'tls_fingerprints', False):
                # Older TShark lacks some fields (JA4 needs 4.2+); use what it accepts.
                tls = probe_fields(TLS_FIELDS, self.popen, env)
                if 'tls.handshake.type' not in tls or len(tls) < 2:
                    tls = ()
            self.tls_fields = tls
            # ARP and DHCP fields are used as complete groups the installed TShark accepts.
            lan = (lan_subset(probe_fields(LAN_FIELDS, self.popen, env))
                   if getattr(threat, 'lan_integrity', False) else ())
            self.lan_fields = lan
            # Untrusted traffic reaches only the dissectors these fields need, and
            # only when this TShark decodes a built-in capture identically that way.
            protocols = restricted_protocols(tshark_fields(dns_names, tls, lan),
                                             popen_runner(self.popen, env, '/usr/bin/tshark'))
            self.protocols = protocols
            with self._lock:
                self._state['dissection'] = 'restricted' if protocols else 'full'
            cap_argv, decode_argv = capture_commands(interface, dns_names, tls, lan, protocols)
            try:
                cap = self.popen(cap_argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                 stderr=subprocess.PIPE, env=env, start_new_session=True)
            except PermissionError:
                helper_denied = True
                raise
            processes.append(cap)
            decoder = self.popen(decode_argv, stdin=cap.stdout, stdout=subprocess.PIPE,
                                 stderr=subprocess.DEVNULL, env=env, start_new_session=True)
            processes.append(decoder)
            cap.stdout.close()
            buffer = bytearray()
            # With names on, a DNS response row lists every address it carries; one
            # longer than the bound is dropped and counted, never allowed to stop
            # the session. Without names an over-long row is still a failure.
            limit, discarding = row_limit(dns_names), False
            deadline = time.monotonic() + MAX_SECONDS + 5
            with selectors.DefaultSelector() as selector:
                os.set_blocking(decoder.stdout.fileno(), False)
                os.set_blocking(cap.stderr.fileno(), False)
                selector.register(decoder.stdout, selectors.EVENT_READ)
                selector.register(cap.stderr, selectors.EVENT_READ)
                decoder_open = True
                with self._lock:
                    self._state.update(state='running', message='Capture active; waiting for usable packet metadata. '
                        + ('TShark is limited to the protocols these fields need. ' if protocols else 'TShark runs with its full protocol set. ')
                        + 'Drop counts arrive when the session ends.')
                while decoder_open and not self._stop.is_set():
                    service.flush_due()
                    if time.monotonic() > deadline:
                        raise ValueError('capture deadline')
                    for key, _ in selector.select(.2):
                        chunk = os.read(key.fd, 4096)
                        if key.fileobj is cap.stderr:
                            if not chunk:
                                selector.unregister(key.fileobj)
                            else:
                                helper_error.extend(chunk[:max(0, MAX_DIAGNOSTIC_BYTES-len(helper_error))])
                            continue
                        if not chunk:
                            selector.unregister(key.fileobj)
                            decoder_open = False
                            continue
                        buffer.extend(chunk)
                        while b'\n' in buffer:
                            row, _, buffer = buffer.partition(b'\n')
                            if self._state['received'] >= MAX_PACKETS:
                                raise ValueError('packet bound')
                            with self._lock:
                                self._state['received'] += 1
                            if discarding:
                                discarding = False
                                with self._lock:
                                    self._state['skipped'] += 1
                                continue
                            try:
                                event = parse_fields(row.decode('ascii'), dns_names=dns_names, tls=tls, lan=lan)
                                if event is not None:
                                    event = _jsonl_event(json.dumps(replace(event, interface=interface).to_dict()))
                            except (ValueError, UnicodeError):
                                event = None
                            if event is None:
                                with self._lock:
                                    self._state['skipped'] += 1
                                continue
                            try:
                                service.process(event, run_id=run_id)
                            except ValidationError as exc:
                                if str(exc) not in {'event timestamp precedes source high watermark','event timestamp exceeds allowed future skew'}:
                                    raise
                                # NIC queues can deliver timestamps out of order.
                                # Keep detector ordering strict; reject this row,
                                # account for the gap and continue finite intake.
                                with self._lock:
                                    self._state['skipped'] += 1
                                    self._state['timestamp_rejected'] += 1
                                continue
                            if self.connections is not None:
                                self.connections.observe(event)
                            with self._lock:
                                self._state['message'] = 'Observed metadata feeds the live view; ordinary records save in batches within two seconds. Findings save promptly. Drop counts arrive when the session ends.'
                        if len(buffer) > limit:
                            if not dns_names:
                                raise ValueError('metadata row bound')
                            discarding = True
                            buffer.clear()
            if self._stop.is_set():
                reason = 'interrupted'
            elif buffer or discarding:
                raise ValueError('incomplete capture metadata')
            else:
                decoder_result = decoder.wait(timeout=3)
                helper_result = cap.wait(timeout=3)
                helper_failed = helper_result != 0
                if decoder_result != 0 or helper_failed:
                    raise ValueError('capture tool failed')
                if self._state['received'] >= MAX_PACKETS:
                    reason = 'event_limit_reached'
            service.flush()
        except StorageCapacityError as exc:
            reason, failure = 'failed', 'CAPTURE_ERROR'
            message = ('Packet storage limit reached. Existing records are preserved; increase the configured storage budget or review retention before restarting.'
                       if str(exc) == 'STORAGE_CAPACITY:HIGH_WATER' else
                       'Packet storage could not be validated. Existing records are preserved; review private storage access before restarting.')
            with self._lock:
                self._state.update(state='failed', message=message)
        except Exception:
            reason, failure = 'failed', 'CAPTURE_ERROR'
            with self._lock:
                self._state.update(state='failed', message='Capture could not continue. Check capture permissions, interface and private data-store access; accepted rows remain available.')
        finally:
            for process in reversed(processes):
                _signal_group(process, signal.SIGTERM)
            for process in reversed(processes):
                try:
                    process.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    _signal_group(process, signal.SIGKILL)
                    process.wait(timeout=2)
            if cap is not None and cap.stderr is not None:
                # The helper is now stopped. Drain a bounded tail without waiting
                # on inherited descriptors or retaining arbitrary error output.
                os.set_blocking(cap.stderr.fileno(), False)
                for _ in range(MAX_DIAGNOSTIC_BYTES // 4096):
                    try:
                        chunk = os.read(cap.stderr.fileno(), 4096)
                    except BlockingIOError:
                        break
                    if not chunk:
                        break
                    helper_error.extend(chunk[:max(0, MAX_DIAGNOSTIC_BYTES-len(helper_error))])
                helper_denied = helper_denied or (
                    helper_failed and _permission_denied(helper_error)
                )
                counts = drop_summary(helper_error, interface=interface)
                if counts is not None:
                    with self._lock:
                        self._state.update(interface_received=counts[0], dropped=counts[1])
            if helper_denied:
                with self._lock:
                    self._state.update(state='failed', failure_reason='permission_required', message=PERMISSION_MESSAGE)
            for process in reversed(processes):
                for stream in (process.stdout, process.stderr):
                    if stream and not stream.closed:
                        stream.close()
            if store:
                try:
                    if service is not None:service.flush()
                    if run_id is not None:
                        if managed:
                            state = self.snapshot()
                            store.finish_ingestion_run(run_id, reason, failure_code=failure,
                                capture_counts=(state['interface_received'], state['dropped'], state['skipped']))
                        else:
                            store.finish_ingestion_run(run_id, reason, failure_code=failure)
                except Exception:
                    with self._lock:
                        self._state.update(state='failed', message='Capture stopped but its receipt needs review before another ingestion run.')
                finally:
                    store.close()
            with self._lock:
                if self._state['state'] != 'failed':
                    dropped = self._state['dropped']
                    drops = ('The capture tool reported no drop count for this session.' if dropped is None else
                             'The capture tool reported no dropped packets.' if dropped == 0 else
                             f"The capture tool reported {dropped} of {self._state['interface_received']} packets dropped; this session's view is incomplete.")
                    self._state.update(state='stopped', message='HUD capture stopped. ' + drops + ' Stored metadata remains in the charts; start another session when needed.')
                self._state['finished_at'] = now()

    def _run_flows(self,interface):
        if self.connections is not None:self.connections.begin(interface)
        try:
            if self.flow_ingestor is None:raise ValueError('Flow source unavailable')
            self.flow_ingestor.start()
            while not self._stop.wait(1):
                status=self.flow_ingestor.snapshot()
                with self._lock:
                    self._state.update(state='running' if status['state']=='connected' else 'starting',
                        accepted=status['imported_flows'],received=status['accepted'],skipped=status['rejected'],
                        message=f'Connection summaries from {status["source"] or "local sensor"}. '+status['message'])
        except (OSError,ValueError):
            with self._lock:self._state.update(state='failed',message='Flow summary collection unavailable; check Sensors and Storage.')
        finally:
            with self._lock:
                if self._state['state']!='failed':self._state.update(state='stopped',message='Flow view stopped; retained summaries remain in Evidence.')
                self._state['finished_at']=now()
