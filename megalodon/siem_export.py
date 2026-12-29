"""Pure SIEM projection functions and a bounded local-file writer.

`docs/external-exchange-contract.md`'s dependency-ordered adoption lists, as
its next open step: "Add pure projection functions for ECS and OCSF plus
golden fixtures; write only to a new private local file and fail before
partial publication." This module is exactly that slice, and nothing else.

`to_ecs_record` / `to_ocsf_record` project one already-accepted MEGALODON
`PacketEvent` + `DetectionResult` pair into a closed, versioned ECS 9.5.0 /
OCSF 1.9.0 record, matching the `ecsRecord`/`ocsfRecord` definitions in
`contracts/external-exchange/v1/schema.json`. `write_export` writes a bounded
batch of already-projected records to one brand-new local file (JSON Lines):
it validates the full record count and byte ceiling before creating anything,
then flushes and synchronizes a private temporary sibling before atomically
publishing the complete file without replacing an existing destination.

Neither profile claims full standard compliance. Each keeps to a minimal,
verifiable field subset and carries every MEGALODON-specific value inside
that standard's own sanctioned vendor-extension mechanism: ECS's free-form
top-level `megalodon` namespace, and OCSF's `unmapped` object plus the
generic `activity_id: 99` ("Other") sentinel for values this repository is
not confident map to a specific upstream enum. `event.original` and any raw
payload field are never produced, matching the contract's exclusion list;
neither is `network_delivery`, a credential, or an endpoint of any kind.

This module performs no network access, no credential handling, no SIEM
delivery, and no SOAR action. A caller gives it already-accepted domain objects
and an explicit destination path: `megalodon siem export`
(`findings_export.py`) does so for stored findings. It is not wired into the
dashboard or the storage layer.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import stat
from types import MappingProxyType
from typing import Any
import uuid

from .models import DetectionResult, PacketEvent

MAX_RECORDS = 10_000
MAX_OUTPUT_BYTES = 16 * 1024 * 1024
PROFILES = frozenset({"ecs-9.5.0", "ocsf-1.9.0"})
REQUIRED_MODE = 0o600

_LOGICAL_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\Z")
_COMPLETENESS = frozenset({"complete", "partial"})
_SOURCE_KINDS = frozenset({"sample", "jsonl", "scapy"})

_ECS_SEVERITY = {"LOW": 25, "MEDIUM": 50, "HIGH": 75, "CRITICAL": 99}
_OCSF_SEVERITY = {
    "LOW": (2, "Low"), "MEDIUM": (3, "Medium"), "HIGH": (4, "High"), "CRITICAL": (5, "Critical"),
}

# IANA's names for what a packet event can call its protocol. ECS and OCSF both have one field for the transport and
# another for the application, and "DNS" does not say which transport carried it.
_TRANSPORTS = {"TCP": "tcp", "UDP": "udp", "ICMP": "icmp", "ICMPV6": "ipv6-icmp", "IGMP": "igmp", "SCTP": "sctp",
               "GRE": "gre", "ESP": "esp", "AH": "ah", "UDPLITE": "udplite"}
_APPLICATIONS = frozenset({"DNS", "MDNS", "LLMNR", "DHCP", "DHCPV6", "HTTP", "TLS", "SSH", "SMTP", "NTP", "QUIC"})

ERROR_CODES = frozenset({
    "INVALID_ID", "INVALID_COMPLETENESS", "INVALID_SOURCE_KIND", "INVALID_TIMESTAMP",
    "INVALID_PROFILE", "INVALID_RECORD", "RECORD_LIMIT_EXCEEDED", "OUTPUT_BYTES_LIMIT_EXCEEDED",
    "DESTINATION_UNSAFE", "DESTINATION_EXISTS", "IO_ERROR",
})


class SiemExportError(ValueError):
    """A fixed, closed diagnostic for the bounded SIEM export boundary."""

    def __init__(self, code: str):
        if code not in ERROR_CODES:
            code = "IO_ERROR"
        super().__init__(f"SIEM_EXPORT_V1:{code}")
        self.code = code


def _fail(code: str) -> None:
    raise SiemExportError(code) from None


def _logical_id(value: object) -> str:
    if type(value) is not str or not _LOGICAL_ID.fullmatch(value):
        _fail("INVALID_ID")
    return value


def _completeness(value: object) -> str:
    if value not in _COMPLETENESS:
        _fail("INVALID_COMPLETENESS")
    return value


def _source_kind(value: object) -> str:
    if value not in _SOURCE_KINDS:
        _fail("INVALID_SOURCE_KIND")
    return value


def _utc_timestamp(value: datetime) -> str:
    if not isinstance(value, datetime) or value.tzinfo is None:
        _fail("INVALID_TIMESTAMP")
    return value.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _epoch_millis(value: datetime) -> int:
    if not isinstance(value, datetime) or value.tzinfo is None:
        _fail("INVALID_TIMESTAMP")
    return int(value.astimezone(timezone.utc).timestamp() * 1000)


def _endpoint(ip: str, port: int | None) -> Mapping[str, Any]:
    result: dict[str, Any] = {"ip": ip}
    if port is not None:
        result["port"] = port
    return MappingProxyType(result)


def _endpoints(event: PacketEvent, detection: DetectionResult) -> tuple[Mapping[str, Any], Mapping[str, Any]]:
    """The finding's two addresses. A finding can name the event's the other way round, or another address
    altogether, and a port belongs to the address it was seen with."""
    if (detection.src_ip, detection.dst_ip) == (event.src_ip, event.dst_ip):
        ports = event.src_port, event.dst_port
    elif (detection.src_ip, detection.dst_ip) == (event.dst_ip, event.src_ip):
        ports = event.dst_port, event.src_port
    else:
        ports = None, None
    return _endpoint(detection.src_ip, ports[0]), _endpoint(detection.dst_ip, ports[1])


def _protocol(event: PacketEvent) -> tuple[str | None, str | None, str | None]:
    """(transport, application, the event's own word when it is neither)."""
    name = event.protocol
    if name in _TRANSPORTS:
        return _TRANSPORTS[name], None, None
    return (None, name.lower(), None) if name in _APPLICATIONS else (None, None, name.lower())


def to_ecs_record(
    event: PacketEvent, detection: DetectionResult, *,
    run_id: str, event_id: str, detection_id: str, source_kind: str,
    ingested_at: datetime, completeness: str = "complete",
) -> Mapping[str, Any]:
    """Project one accepted event/detection pair into one bounded ECS record."""
    run_id = _logical_id(run_id)
    event_id = _logical_id(event_id)
    detection_id = _logical_id(detection_id)
    rule_id = _logical_id(detection.rule_id)
    source_kind = _source_kind(source_kind)
    completeness = _completeness(completeness)

    megalodon: dict[str, Any] = {
        "schema_version": "megalodon-ecs-profile-v1",
        "run_id": run_id,
        "event_id": event_id,
        "detection_id": detection_id,
        "source_kind": source_kind,
        "recommendation": detection.recommendation,
        "completeness": completeness,
        "projection_version": "1",
    }
    if detection.suppressed_reason:
        megalodon["suppressed_reason"] = detection.suppressed_reason
    source, destination = _endpoints(event, detection)
    transport, application, other = _protocol(event)
    network: dict[str, Any] = {"bytes": event.byte_count}
    if transport:
        network["transport"] = transport
    if application:
        network["protocol"] = application
    if other:
        megalodon["protocol"] = other

    return MappingProxyType({
        "@timestamp": _utc_timestamp(detection.detected_at),
        "event": MappingProxyType({
            "kind": "alert",
            "category": ("network", "intrusion_detection"),
            "type": ("info",),
            "severity": _ECS_SEVERITY[detection.severity],
            "id": detection_id,
            "dataset": "megalodon.detection",
            "ingested": _utc_timestamp(ingested_at),
        }),
        "source": source,
        "destination": destination,
        "network": MappingProxyType(network),
        "message": detection.message,
        "rule": MappingProxyType({"id": rule_id}),
        "megalodon": MappingProxyType(megalodon),
    })


def to_ocsf_record(
    event: PacketEvent, detection: DetectionResult, *,
    run_id: str, event_id: str, detection_id: str, source_kind: str,
    ingested_at: datetime, completeness: str = "complete",
) -> Mapping[str, Any]:
    """Project one accepted event/detection pair into one bounded OCSF record."""
    run_id = _logical_id(run_id)
    event_id = _logical_id(event_id)
    detection_id = _logical_id(detection_id)
    rule_id = _logical_id(detection.rule_id)
    source_kind = _source_kind(source_kind)
    completeness = _completeness(completeness)
    severity_id, severity_name = _OCSF_SEVERITY[detection.severity]

    unmapped: dict[str, Any] = {
        "schema_version": "megalodon-ocsf-profile-v1",
        "run_id": run_id,
        "event_id": event_id,
        "detection_id": detection_id,
        "rule_id": rule_id,
        "source_kind": source_kind,
        "recommendation": detection.recommendation,
        "byte_count": event.byte_count,
        "completeness": completeness,
        "projection_version": "1",
        "megalodon_activity": "detection",
    }
    if detection.suppressed_reason:
        unmapped["suppressed_reason"] = detection.suppressed_reason
    source, destination = _endpoints(event, detection)
    transport, application, other = _protocol(event)
    if other:
        unmapped["protocol"] = other

    record: dict[str, Any] = {
        "class_uid": 4001,
        "class_name": "Network Activity",
        "category_uid": 4,
        "category_name": "Network Activity",
        "activity_id": 99,
        "activity_name": "Other",
        "type_uid": 400199,                              # class_uid * 100 + activity_id
        "severity_id": severity_id,
        "severity": severity_name,
        "time": _epoch_millis(detection.detected_at),
        "metadata": MappingProxyType({
            "version": "1.9.0",
            "product": MappingProxyType({"name": "MEGALODON", "vendor_name": "MEGALODON"}),
            "uid": detection_id,
        }),
        "src_endpoint": source,
        "dst_endpoint": destination,
        # 0 is "Unknown": an event does not record which side of this machine's network started it.
        "connection_info": MappingProxyType(
            {"direction_id": 0, **({"protocol_name": transport} if transport else {})}),
        "message": detection.message,
        "unmapped": MappingProxyType(unmapped),
    }
    if application:
        record["app_protocol_name"] = application
    return MappingProxyType(record)


def _freeze(value: Any) -> Any:
    if isinstance(value, Mapping):
        if any(type(key) is not str for key in value):
            raise TypeError("non-string JSON key")
        return {key: _freeze(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_freeze(item) for item in value]
    return value


def _line_bytes(record: Mapping[str, Any]) -> bytes:
    if not isinstance(record, Mapping):
        _fail("INVALID_RECORD")
    try:
        plain = _freeze(record)
        encoded = json.dumps(plain, sort_keys=True, separators=(",", ":"), allow_nan=False)
        return (encoded + "\n").encode("utf-8")
    except (TypeError, ValueError, RecursionError, UnicodeError):
        _fail("INVALID_RECORD")


def _publish_export(parent_descriptor: int, name: str, payload: bytes) -> None:
    """Publish only a complete sibling; never replace or remove the final name."""
    temporary = f".megalodon-siem-{uuid.uuid4().hex}.tmp"
    temporary_created = False
    descriptor: int | None = None
    primary_error: BaseException | None = None
    try:
        # As with offline report output, every operation stays relative to the
        # held directory. O_EXCL also protects a colliding temporary entry.
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        descriptor = os.open(temporary, flags, REQUIRED_MODE, dir_fd=parent_descriptor)
        temporary_created = True
        stream = os.fdopen(descriptor, "wb")
        descriptor = None  # The stream now owns closure, including on failure.
        with stream:
            if stream.write(payload) != len(payload):
                raise OSError("short export write")
            stream.flush()
            os.fsync(stream.fileno())
        try:
            os.link(temporary, name, src_dir_fd=parent_descriptor,
                    dst_dir_fd=parent_descriptor, follow_symlinks=False)
        except FileExistsError:
            _fail("DESTINATION_EXISTS")
        os.unlink(temporary, dir_fd=parent_descriptor)
        temporary_created = False
        os.fsync(parent_descriptor)
    except OSError:
        primary_error = SiemExportError("IO_ERROR")
        raise primary_error from None
    except BaseException as exc:
        primary_error = exc
        raise
    finally:
        cleanup_failed = False
        if descriptor is not None:
            try:
                os.close(descriptor)
            except OSError:
                cleanup_failed = True
        if temporary_created:
            try:
                os.unlink(temporary, dir_fd=parent_descriptor)
            except OSError:
                cleanup_failed = True
        if cleanup_failed:
            if primary_error is not None:
                BaseException.add_note(primary_error, "SIEM export temporary cleanup failed")
            else:
                _fail("IO_ERROR")


def write_export(
    records: Sequence[Mapping[str, Any]], destination_path: str | os.PathLike[str], *, profile: str,
) -> Mapping[str, Any]:
    """Write an already-projected, bounded batch to one brand-new local file.

    Every record and the total byte ceiling are checked before any file is
    created: a rejected batch never creates or touches `destination_path`.
    A private temporary sibling is flushed, synchronized and closed before a
    no-clobber hard link publishes it. The parent must prevent other local users
    from replacing that sibling. IO_ERROR after publication can leave a complete
    destination with unconfirmed durability; it must never be blindly replaced.
    """
    if profile not in PROFILES:
        _fail("INVALID_PROFILE")
    if len(records) > MAX_RECORDS:
        _fail("RECORD_LIMIT_EXCEEDED")

    payload_buffer = bytearray()
    for record in records:
        line = _line_bytes(record)
        if len(line) > MAX_OUTPUT_BYTES - len(payload_buffer):
            _fail("OUTPUT_BYTES_LIMIT_EXCEEDED")
        payload_buffer.extend(line)
    payload = bytes(payload_buffer)

    write_new_file(payload, destination_path)
    return MappingProxyType({
        "schema_version": "megalodon-siem-export-receipt-v1",
        "profile": profile,
        "record_count": len(records),
        "output_bytes": len(payload),
        "output_mode": "new_local_file_only",
        "network_delivery": False,
        "credentials": False,
    })


def write_new_file(payload: bytes, destination_path: str | os.PathLike[str]) -> None:
    """Publish ``payload`` as one brand-new private file; refuse an existing or unsafe destination."""
    if "\x00" in os.fsdecode(destination_path):
        _fail("DESTINATION_UNSAFE")
    destination = Path(os.fspath(destination_path))
    name = destination.name
    if not name or name in {".", ".."}:
        _fail("DESTINATION_UNSAFE")
    flags = os.O_RDONLY | os.O_DIRECTORY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        parent_descriptor = os.open(destination.parent, flags)
    except OSError:
        _fail("DESTINATION_UNSAFE")
    primary_error: BaseException | None = None
    try:
        info = os.fstat(parent_descriptor)
        # Match the trusted-directory rule used by storage: an untrusted local
        # user must not be able to substitute the temporary name before linking.
        if (info.st_uid not in {0, os.geteuid()}
                or (info.st_mode & (stat.S_IWGRP | stat.S_IWOTH) and not info.st_mode & stat.S_ISVTX)):
            _fail("DESTINATION_UNSAFE")
        try:
            os.stat(name, dir_fd=parent_descriptor, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            _fail("DESTINATION_EXISTS")
        _publish_export(parent_descriptor, name, payload)
    except OSError:
        primary_error = SiemExportError("IO_ERROR")
        raise primary_error from None
    except BaseException as exc:
        primary_error = exc
        raise
    finally:
        try:
            os.close(parent_descriptor)
        except OSError:
            if primary_error is not None:
                BaseException.add_note(primary_error, "SIEM export directory closure failed")
            else:
                _fail("IO_ERROR")
