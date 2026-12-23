"""Metadata-only event sources: JSONL, deterministic sample data, and optional Scapy."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import queue
import time
from threading import Event, Lock
from typing import Iterator, TextIO

from .capabilities import runtime_platform
from .models import MAX_DNS_ANSWERS, PacketEvent
from .validation import SQLITE_INTEGER_MAX, ValidationError, parse_dns_name, parse_ip


class CaptureError(RuntimeError):
    """Raised when an event source cannot be opened or decoded."""


MAX_JSONL_LINE_BYTES = 64 * 1024
MAX_JSONL_SKIPPED_LINES = 65_536
MAX_JSONL_INPUT_BYTES = 256 * 1024 * 1024
_JSONL_FIELDS = frozenset({
    "observed_at", "timestamp", "src_ip", "dst_ip", "protocol", "src_port",
    "dst_port", "tcp_flags", "dns_query_length", "byte_count", "interface", "metadata",
    "dns_query_name", "dns_answers", "tls_ja3", "tls_ja4", "tls_sni",
    "arp_opcode", "arp_sender_mac", "dhcp_message_type", "dhcp_server_id",
    "nd_type", "nd_mac", "nd_target", "ra_router_lifetime",
})
MAX_SCAPY_QUEUE_EVENTS = 1024
SCAPY_QUEUE_POLL_SECONDS = 0.25
SCAPY_STARTUP_TIMEOUT_SECONDS = 5.0
SCAPY_SHUTDOWN_TIMEOUT_SECONDS = 2.0
_SCAPY_TCP_FLAG_BITS = (
    (0x01, "FIN"),
    (0x02, "SYN"),
    (0x04, "RST"),
    (0x08, "PSH"),
    (0x10, "ACK"),
    (0x20, "URG"),
    (0x40, "ECE"),
    (0x80, "CWR"),
)
_SCAPY_TCP_FLAG_MASK = sum(bit for bit, _ in _SCAPY_TCP_FLAG_BITS)


class _BoundedCaptureQueue:
    """Non-blocking callback queue that fails the stream after first overflow."""

    def __init__(self, maximum: int = MAX_SCAPY_QUEUE_EVENTS):
        if isinstance(maximum, bool) or not isinstance(maximum, int) or maximum < 1:
            raise ValueError("capture queue maximum must be a positive integer")
        self._events: queue.Queue[PacketEvent] = queue.Queue(maxsize=maximum)
        self._overflowed = Event()
        self._stats_lock = Lock()
        self._offered = 0
        self._accepted = 0
        self._dropped = 0

    def offer(self, event: PacketEvent) -> bool:
        with self._stats_lock:
            self._offered += 1
            if self._overflowed.is_set():
                self._dropped += 1
                return False
            try:
                self._events.put_nowait(event)
            except queue.Full:
                self._overflowed.set()
                self._dropped += 1
                return False
            self._accepted += 1
            return True

    def take(self) -> PacketEvent | None:
        if self._overflowed.is_set():
            raise self._overflow_error()
        try:
            event = self._events.get(timeout=SCAPY_QUEUE_POLL_SECONDS)
        except queue.Empty:
            if self._overflowed.is_set():
                raise self._overflow_error() from None
            return None
        if self._overflowed.is_set():
            raise self._overflow_error()
        return event

    def telemetry(self) -> dict[str, int | bool]:
        """Return bounded in-memory queue/drop counters for diagnostics."""
        with self._stats_lock:
            return {
                "capacity": self._events.maxsize,
                "offered": self._offered,
                "accepted": self._accepted,
                "dropped": self._dropped,
                "queued": self._events.qsize(),
                "overflowed": self._overflowed.is_set(),
            }

    def _overflow_error(self) -> CaptureError:
        return CaptureError(
            f"live capture queue exceeded {self._events.maxsize} events; capture stopped"
        )



def _scapy_dns_answers(dns: object) -> tuple[str, ...] | None:
    """A and AAAA addresses of one scapy DNS response, at most MAX_DNS_ANSWERS; None when it has none.

    Scapy 2.5 keeps the answer section as a list of records; older layouts chain
    them as payloads, so both are walked. Other record types are skipped.
    """
    section = getattr(dns, "an", None)
    records: list[object] = []
    if isinstance(section, list):
        records = section
    else:
        while section is not None and len(records) < 256 and getattr(section, "name", "") not in {"", "NoPayload"}:
            records.append(section)
            section = getattr(section, "payload", None)
    found: list[str] = []
    for record in records:
        if getattr(record, "type", None) not in {1, 28}:
            continue
        try:
            address = parse_ip(record.rdata if isinstance(record.rdata, str) else str(record.rdata))
        except (AttributeError, ValidationError):
            continue
        if address not in found:
            found.append(address)
        if len(found) == MAX_DNS_ANSWERS:
            break
    return tuple(found) or None

def _normalize_scapy_tcp_flags(value: object) -> frozenset[str]:
    """Translate Scapy's FlagValue bitmask into PacketEvent flag names."""
    if isinstance(value, bool):
        raise ValidationError("invalid Scapy TCP flag bitmask")
    try:
        bitmask = int(value)
    except (TypeError, ValueError, OverflowError) as exc:
        raise ValidationError("invalid Scapy TCP flag bitmask") from exc
    if bitmask < 0 or bitmask & ~_SCAPY_TCP_FLAG_MASK:
        raise ValidationError("unsupported Scapy TCP flag bitmask")
    return frozenset(name for bit, name in _SCAPY_TCP_FLAG_BITS if bitmask & bit)


def _thread_is_alive(sniffer: object) -> bool | None:
    """Return a reliable thread state, or None when the adapter cannot say."""
    thread = getattr(sniffer, "thread", None)
    if thread is None:
        return False
    probe = getattr(thread, "is_alive", None)
    if not callable(probe):
        return None
    try:
        alive = probe()
    except Exception:
        return None
    return alive if isinstance(alive, bool) else None


def _raise_if_sniffer_failed(sniffer: object, message: str) -> None:
    if isinstance(getattr(sniffer, "exception", None), BaseException):
        raise CaptureError(message) from None


def _wait_for_sniffer_start(sniffer: object) -> None:
    deadline = time.monotonic() + SCAPY_STARTUP_TIMEOUT_SECONDS
    while True:
        _raise_if_sniffer_failed(sniffer, "live capture failed during startup")
        running = getattr(sniffer, "running", None)
        if running is True or not isinstance(running, bool):
            return
        if _thread_is_alive(sniffer) is False:
            raise CaptureError("live capture stopped during startup") from None
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise CaptureError("live capture startup timed out") from None
        time.sleep(min(SCAPY_QUEUE_POLL_SECONDS, remaining))


def _check_sniffer_liveness(sniffer: object) -> None:
    _raise_if_sniffer_failed(sniffer, "live capture failed after startup")
    running = getattr(sniffer, "running", None)
    alive = _thread_is_alive(sniffer)
    if running is False or alive is False:
        raise CaptureError("live capture stopped unexpectedly") from None


def _stop_sniffer_bounded(sniffer: object) -> None:
    """Stop without Scapy's unbounded join, then bound the native thread wait."""
    sniffer.stop(join=False)  # type: ignore[attr-defined]
    thread = getattr(sniffer, "thread", None)
    join = getattr(thread, "join", None)
    if thread is None or not callable(join):
        raise CaptureError(
            "unable to verify live capture shutdown; shutdown is unverified"
        ) from None
    join(SCAPY_SHUTDOWN_TIMEOUT_SECONDS)
    alive = _thread_is_alive(sniffer)
    if alive is True:
        raise CaptureError(
            "unable to stop live capture; shutdown deadline exceeded"
        ) from None
    if alive is not False:
        raise CaptureError(
            "unable to verify live capture shutdown; shutdown is unverified"
        ) from None


def _jsonl_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValidationError("duplicate JSONL field")
        result[key] = value
    return result


def _jsonl_integer(text: str) -> int:
    if len(text) > 19 or text.startswith("-"):
        raise ValidationError("invalid JSONL integer")
    value = int(text)
    if value > SQLITE_INTEGER_MAX:
        raise ValidationError("invalid JSONL integer")
    return value


def _jsonl_reject_number(_: str) -> None:
    raise ValidationError("invalid JSONL number")


def _jsonl_event(text: str) -> PacketEvent:
    # The root object may contain only flat metadata or a flag array. Scan
    # before decoding so recursion and discarded extension fields cost no more
    # than the line bound. Brackets inside escaped strings are not structure.
    depth, quoted, escaped = 0, False, False
    for char in text:
        if quoted:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                quoted = False
        elif char == '"':
            quoted = True
        elif char in "{[":
            depth += 1
            if depth > 2:
                raise ValidationError("invalid JSONL depth")
        elif char in "}]":
            depth -= 1
    value = json.loads(
        text, object_pairs_hook=_jsonl_object, parse_int=_jsonl_integer,
        parse_float=_jsonl_reject_number, parse_constant=_jsonl_reject_number,
    )
    if not isinstance(value, dict) or not value.keys() <= _JSONL_FIELDS:
        raise ValidationError("invalid JSONL fields")
    if "observed_at" in value and "timestamp" in value:
        raise ValidationError("ambiguous JSONL timestamp")
    return PacketEvent.from_mapping(value)


def iter_jsonl(
    stream: TextIO,
    *,
    max_line_bytes: int = MAX_JSONL_LINE_BYTES,
    max_skipped_lines: int = MAX_JSONL_SKIPPED_LINES,
    max_input_bytes: int = MAX_JSONL_INPUT_BYTES,
) -> Iterator[PacketEvent]:
    if type(max_line_bytes) is not int or not 1 <= max_line_bytes <= MAX_JSONL_LINE_BYTES:
        raise ValueError("max_line_bytes must be an integer between 1 and 65536")
    if (
        type(max_skipped_lines) is not int
        or not 0 <= max_skipped_lines <= MAX_JSONL_SKIPPED_LINES
    ):
        raise ValueError(
            "max_skipped_lines must be an integer between 0 and 65536"
        )
    if (
        type(max_input_bytes) is not int
        or not 1 <= max_input_bytes <= MAX_JSONL_INPUT_BYTES
    ):
        raise ValueError(
            "max_input_bytes must be an integer between 1 and 268435456"
        )
    line_number = 0
    skipped_lines = 0
    input_bytes = 0
    while True:
        try:
            line = stream.readline(max_line_bytes + 1)
            encoded_size = len(line.encode("utf-8"))
        except UnicodeError:
            raise CaptureError(f"invalid JSONL event at line {line_number + 1}") from None
        if not line:
            break
        line_number += 1
        input_bytes += encoded_size
        if input_bytes > max_input_bytes:
            raise CaptureError(
                f"JSONL input-byte limit exceeded at line {line_number}"
            ) from None
        if len(line) > max_line_bytes or encoded_size > max_line_bytes:
            raise CaptureError(
                f"JSONL event at line {line_number} exceeds {max_line_bytes} bytes"
            )
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            skipped_lines += 1
            if skipped_lines > max_skipped_lines:
                raise CaptureError(
                    "JSONL skipped-line limit exceeded "
                    f"at line {line_number}"
                )
            continue
        try:
            yield _jsonl_event(stripped)
        except (
            json.JSONDecodeError,
            KeyError,
            OverflowError,
            RecursionError,
            TypeError,
            ValidationError,
        ):
            raise CaptureError(f"invalid JSONL event at line {line_number}") from None


def iter_sample(*, include_demo_threat: bool = False) -> Iterator[PacketEvent]:
    start = datetime.now(timezone.utc)
    for index in range(12):
        yield PacketEvent(
            observed_at=start + timedelta(milliseconds=index * 100),
            src_ip="192.0.2.10",
            dst_ip="198.51.100.20",
            protocol="TCP",
            src_port=50000 + index,
            dst_port=443,
            tcp_flags=frozenset({"ACK"}),
            byte_count=512,
            interface="sample",
        )
    yield PacketEvent(
        observed_at=start + timedelta(seconds=2),
        src_ip="192.0.2.11",
        dst_ip="198.51.100.53",
        protocol="DNS",
        src_port=53000,
        dst_port=53,
        dns_query_length=32,
        byte_count=140,
        interface="sample",
    )
    if include_demo_threat:
        for index in range(100):
            yield PacketEvent(
                observed_at=start + timedelta(seconds=4, milliseconds=index * 10),
                src_ip="8.8.8.8",
                dst_ip="192.0.2.20",
                protocol="TCP",
                src_port=40000 + (index % 1000),
                dst_port=22,
                tcp_flags=frozenset({"SYN"}),
                byte_count=60,
                interface="sample",
            )
        yield PacketEvent(
            observed_at=start + timedelta(seconds=6),
            src_ip="8.8.4.4",
            dst_ip="192.0.2.53",
            protocol="DNS",
            src_port=5353,
            dst_port=53,
            dns_query_length=90,
            byte_count=300,
            interface="sample",
        )
        # Threat-signal demo (synthetic): the SYN burst above already targets SSH
        # (BRUTE_FORCE). One internal host then sweeps its subnet, uploads a large
        # volume to one public address and beacons on a fixed five-second cadence.
        internal = "192.168.50.10"
        for index in range(24):
            yield PacketEvent(
                observed_at=start + timedelta(seconds=7, milliseconds=index * 10),
                src_ip=internal, dst_ip=f"192.168.50.{100 + index}", protocol="TCP",
                src_port=41000 + index, dst_port=445, tcp_flags=frozenset({"SYN"}),
                byte_count=60, interface="sample",
            )
        for index in range(2):
            yield PacketEvent(
                observed_at=start + timedelta(seconds=8, milliseconds=index * 500),
                src_ip=internal, dst_ip="8.8.8.8", protocol="TCP", src_port=42000,
                dst_port=443, tcp_flags=frozenset({"ACK", "PSH"}),
                byte_count=64 * 1024 * 1024, interface="sample",
            )
        for index in range(9):
            yield PacketEvent(
                observed_at=start + timedelta(seconds=10 + 5 * index),
                src_ip=internal, dst_ip="8.8.8.8", protocol="TCP",
                src_port=43000 + index, dst_port=8443, tcp_flags=frozenset({"SYN"}),
                byte_count=60, interface="sample",
            )


def iter_scapy(interface: str, *, dns_names: bool = False) -> Iterator[PacketEvent]:
    if runtime_platform() != "linux":
        raise CaptureError("live Scapy capture is supported only on Linux")
    if not interface:
        raise CaptureError("a capture interface is required for the scapy source")
    try:
        from scapy.all import AsyncSniffer, DNS, DNSQR, IP, IPv6, TCP, UDP
    except ImportError:
        raise CaptureError("install the optional capture extra: pip install -e '.[capture]'") from None

    events = _BoundedCaptureQueue()
    # Wall-clock stamps can step back (NTP, resume). Keep them non-decreasing
    # for this run so the detector's per-source ordering does not end it.
    last_observed = datetime.min.replace(tzinfo=timezone.utc)

    def callback(packet: object) -> None:
        nonlocal last_observed
        try:
            if IP in packet:
                network = packet[IP]
                src_ip, dst_ip = network.src, network.dst
            elif IPv6 in packet:
                network = packet[IPv6]
                src_ip, dst_ip = network.src, network.dst
            else:
                return

            protocol = "IP"
            src_port = dst_port = None
            flags: frozenset[str] = frozenset()
            if TCP in packet:
                protocol = "TCP"
                layer = packet[TCP]
                src_port, dst_port = int(layer.sport), int(layer.dport)
                flags = _normalize_scapy_tcp_flags(layer.flags)
            elif UDP in packet:
                protocol = "UDP"
                layer = packet[UDP]
                src_port, dst_port = int(layer.sport), int(layer.dport)

            query_length = None
            query_name = None
            answers = None
            # Only unicast DNS (port 53) answers count; multicast DNS and LLMNR name local hosts.
            if dns_names and src_port == 53 and DNS in packet and packet[DNS].qr == 1:
                answers = _scapy_dns_answers(packet[DNS])
            if DNS in packet and DNSQR in packet:
                protocol = "DNS"
                # A response (qr=1) echoes the client's question; measuring it
                # would attribute the client's name to the resolver.
                query = packet[DNSQR].qname if packet[DNS].qr == 0 else None
                if query is not None:
                    # Scapy keeps the root label's trailing dot; other adapters
                    # report the name without it.
                    query_length = len(query.rstrip(b"." if isinstance(query, bytes) else "."))
                    if dns_names:
                        # Opt-in only; an unparseable name is dropped, not the packet.
                        try:
                            text = query.decode("ascii") if isinstance(query, bytes) else query
                            query_name = parse_dns_name(text)
                        except (UnicodeDecodeError, ValidationError):
                            query_name = None

            last_observed = max(last_observed, datetime.now(timezone.utc))
            events.offer(
                PacketEvent(
                    observed_at=last_observed,
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    protocol=protocol,
                    src_port=src_port,
                    dst_port=dst_port,
                    tcp_flags=flags,
                    dns_query_length=query_length,
                    byte_count=len(packet),
                    interface=interface,
                    dns_query_name=query_name,
                    dns_answers=answers,
                )
            )
        except (KeyError, TypeError, ValueError, ValidationError):
            # A malformed packet is ignored; raw packet data is never logged.
            return

    sniffer: object | None = None
    primary_error: BaseException | None = None
    try:
        try:
            sniffer = AsyncSniffer(iface=interface, prn=callback, store=False)
            sniffer.start()
        except Exception:  # scapy raises several platform-specific errors
            raise CaptureError("unable to start live capture") from None
        try:
            _wait_for_sniffer_start(sniffer)
        except CaptureError:
            raise
        except Exception:
            raise CaptureError("unable to start live capture") from None

        while True:
            event = events.take()
            if event is not None:
                yield event
                continue
            _check_sniffer_liveness(sniffer)
    except BaseException as exc:
        primary_error = exc
        raise
    finally:
        if sniffer is not None:
            try:
                _stop_sniffer_bounded(sniffer)
            except BaseException as exc:
                if primary_error is not None and not isinstance(primary_error, GeneratorExit):
                    BaseException.add_note(
                        primary_error,
                        "live capture cleanup failed; shutdown is unverified",
                    )
                elif isinstance(exc, CaptureError):
                    raise
                elif isinstance(exc, Exception):
                    raise CaptureError(
                        "unable to stop live capture; shutdown is unverified"
                    ) from None
                else:
                    raise
