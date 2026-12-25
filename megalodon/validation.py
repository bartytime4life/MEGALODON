"""Input validation and normalization for untrusted network metadata."""

from __future__ import annotations

from datetime import datetime, timezone
import ipaddress
import json
import math
import re
from collections.abc import Mapping
from typing import Any


class ValidationError(ValueError):
    """Raised when an event or policy value is not safe to use."""


_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")
# Surrogate code points (e.g. a lone JSON "\ud800") cannot be stored as UTF-8.
_SURROGATES = re.compile("[\ud800-\udfff]")
_INTEGER_TEXT = re.compile(r"[0-9]+")
SQLITE_INTEGER_MAX = (1 << 63) - 1
PACKET_SOURCE_ADAPTERS = frozenset({"tshark-fields-v1"})


def parse_ip(value: Any) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValidationError("IP address must be a non-empty string")
    candidate = value.strip()
    if "%" in candidate:
        raise ValidationError("IPv6 zone identifiers are not accepted")
    try:
        return ipaddress.ip_address(candidate).compressed
    except ValueError as exc:
        raise ValidationError("invalid IP address") from exc


def parse_network(value: str) -> ipaddress._BaseNetwork:
    try:
        network = ipaddress.ip_network(value, strict=False)
    except ValueError as exc:
        raise ValidationError("invalid network") from exc
    # ::ffff:a.b.c.d/N names the IPv4 hosts a.b.c.d/(N-96). Keeping the IPv6
    # spelling would leave the IPv4 address itself outside a protected network.
    if network.version == 6 and network.prefixlen >= 96:
        mapped = network.network_address.ipv4_mapped
        if mapped is not None:
            return ipaddress.ip_network((mapped, network.prefixlen - 96))
    return network


def _parse_integer(
    value: Any, field_name: str, *, maximum: int | None = None
) -> int:
    if isinstance(value, bool):
        raise ValidationError(f"{field_name} must be an integer")
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        candidate = value.strip()
        if _INTEGER_TEXT.fullmatch(candidate):
            # Bound decimal conversion before int(): admission must not depend
            # on Python's configurable integer-string digit limit. Leading
            # zeroes do not change the value or require a large conversion.
            candidate = candidate.lstrip("0") or "0"
            if maximum is not None and len(candidate) > len(str(maximum)):
                raise ValidationError(f"{field_name} must be <= {maximum}")
            try:
                return int(candidate)
            except ValueError:
                raise ValidationError(f"{field_name} must be an integer") from None
    raise ValidationError(f"{field_name} must be an integer")


def parse_port(value: Any, *, allow_none: bool = True) -> int | None:
    if value is None and allow_none:
        return None
    port = _parse_integer(value, "port", maximum=65535)
    if not 0 <= port <= 65535:
        raise ValidationError("port outside 0..65535")
    return port


def parse_nonnegative_int(
    value: Any,
    field_name: str,
    *,
    maximum: int | None = None,
) -> int:
    parsed = _parse_integer(value, field_name, maximum=maximum)
    if parsed < 0:
        raise ValidationError(f"{field_name} must be non-negative")
    if maximum is not None and parsed > maximum:
        raise ValidationError(f"{field_name} must be <= {maximum}")
    return parsed


def parse_timestamp(value: Any) -> datetime:
    if value is None or value == "":
        raise ValidationError("timestamp must be present and timezone-aware")
    if isinstance(value, datetime):
        result = value
    elif isinstance(value, str):
        candidate = value.strip().replace("Z", "+00:00")
        try:
            result = datetime.fromisoformat(candidate)
        except ValueError as exc:
            raise ValidationError("invalid ISO timestamp") from exc
    else:
        raise ValidationError("timestamp must be an ISO string")
    if result.tzinfo is None or result.utcoffset() is None:
        raise ValidationError("timestamp must include an explicit UTC offset")
    try:
        return result.astimezone(timezone.utc)
    except (OverflowError, ValueError) as exc:
        raise ValidationError("timestamp is outside the supported UTC range") from exc


def parse_flags(value: Any) -> frozenset[str]:
    if value is None or value == "":
        return frozenset()
    if isinstance(value, str):
        raw = value.replace("|", ",").replace(" ", ",").split(",")
    elif isinstance(value, (list, tuple, set, frozenset)):
        raw = value
    else:
        raise ValidationError("tcp_flags must be a string or sequence")
    flags = {str(item).strip().upper() for item in raw if str(item).strip()}
    allowed = {"FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR"}
    unknown = flags - allowed
    if unknown:
        raise ValidationError("unknown TCP flags")
    return frozenset(flags)


def safe_text(value: Any, field_name: str, max_length: int = 512) -> str:
    if not isinstance(value, str):
        raise ValidationError(f"{field_name} must be text")
    if _CONTROL_CHARS.search(value):
        raise ValidationError(f"{field_name} contains control characters")
    if len(value) > max_length:
        raise ValidationError(f"{field_name} exceeds {max_length} characters")
    if _SURROGATES.search(value):
        raise ValidationError(f"{field_name} is not valid UTF-8 text")
    return value


def validate_metadata(
    value: Any,
    *,
    max_depth: int = 4,
    max_items: int = 64,
    max_text: int = 256,
    max_bytes: int = 8192,
) -> dict[str, Any]:
    """Validate bounded, JSON-safe metadata without retaining packet payloads."""
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ValidationError("metadata must be an object")

    visited = 0

    def walk(item: Any, depth: int) -> None:
        nonlocal visited
        visited += 1
        if visited > max_items:
            raise ValidationError(f"metadata exceeds {max_items} items")
        if depth > max_depth:
            raise ValidationError(f"metadata exceeds depth {max_depth}")
        if isinstance(item, dict):
            for key, nested in item.items():
                if not isinstance(key, str):
                    raise ValidationError("metadata keys must be text")
                safe_text(key, "metadata key", max_text)
                walk(nested, depth + 1)
        elif isinstance(item, list):
            for nested in item:
                walk(nested, depth + 1)
        elif isinstance(item, str):
            safe_text(item, "metadata value", max_text)
        elif isinstance(item, (bool, int)) or item is None:
            return
        elif isinstance(item, float):
            if not math.isfinite(item):
                raise ValidationError("metadata numbers must be finite")
        else:
            raise ValidationError("metadata contains a non-JSON value")

    walk(value, 0)
    try:
        serialized = json.dumps(
            value,
            sort_keys=True,
            ensure_ascii=False,
            allow_nan=False,
            separators=(",", ":"),
        )
    except (TypeError, ValueError, RecursionError) as exc:
        raise ValidationError("metadata must be JSON serializable") from exc
    if len(serialized.encode("utf-8")) > max_bytes:
        raise ValidationError(f"metadata exceeds {max_bytes} bytes")
    return value


def validate_packet_metadata(value: Any) -> dict[str, str]:
    """Return the closed, adapter-owned PacketEvent extension record.

    PacketEvent already has typed fields for every runtime observation used by
    the core. This extension point may attest which reviewed adapter produced a
    record, but it may not become a generic payload, hash, credential, or
    arbitrary sensor-data channel.
    """
    if value is None:
        return {}
    if not isinstance(value, Mapping):
        raise ValidationError("packet metadata must be an object")
    if set(value) - {"source_adapter"}:
        raise ValidationError("packet metadata contains unsupported fields")
    if "source_adapter" not in value:
        return {}
    adapter = safe_text(value["source_adapter"], "source_adapter", 64).strip()
    if adapter not in PACKET_SOURCE_ADAPTERS:
        raise ValidationError("packet metadata contains an unsupported source adapter")
    return {"source_adapter": adapter}


_DNS_LABEL = re.compile(r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?")


def parse_dns_name(value: Any) -> str:
    """A canonical DNS query name: lowercase, no root dot, valid labels, <= 253 chars.

    Names are bounded, printable ASCII and never resolved here.
    """
    if not isinstance(value, str):
        raise ValidationError("dns_query_name must be text")
    # ASCII before lowercasing: U+212A KELVIN SIGN lowercases to "k".
    name = value.strip()
    if not name.isascii():
        raise ValidationError("dns_query_name is not a valid DNS name")
    name = name.lower()
    if name.endswith("."):
        name = name[:-1]
    if not name or len(name) > 253:
        raise ValidationError("dns_query_name is not a valid DNS name")
    if not all(_DNS_LABEL.fullmatch(label) for label in name.split(".")):
        raise ValidationError("dns_query_name is not a valid DNS name")
    return name


_JA3 = re.compile(r"[0-9a-f]{32}")
# JA4: protocol, TLS version, SNI flag, cipher and extension counts, ALPN, two hashes.
_JA4 = re.compile(r"[tqd][0-9a-z]{2}[di][0-9]{4}[0-9a-z]{2}_[0-9a-f]{12}_[0-9a-f]{12}")


_MAC = re.compile(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}")


def parse_mac(value: Any) -> str:
    """A canonical unicast Ethernet address: lowercase colon-separated, not all zero."""
    text = value.strip().lower().replace("-", ":") if isinstance(value, str) else ""
    if _MAC.fullmatch(text) is None or text == "00:00:00:00:00:00" or int(text[:2], 16) & 1:
        raise ValidationError("a hardware address must be a unicast Ethernet address")
    return text


def parse_ja3(value: Any) -> str:
    if not isinstance(value, str) or not value.strip().isascii() or _JA3.fullmatch(value.strip().lower()) is None:
        raise ValidationError("tls_ja3 must be a 32-character hexadecimal MD5")
    return value.strip().lower()


def parse_ja4(value: Any) -> str:
    if not isinstance(value, str) or not value.strip().isascii() or _JA4.fullmatch(value.strip().lower()) is None:
        raise ValidationError("tls_ja4 is not a valid JA4 fingerprint")
    return value.strip().lower()


# RFC 6052's well-known NAT64 prefix: the low 32 bits are the IPv4 host. The local-use 64:ff9b:1::/48 places it where
# its operator chose, so what it carries cannot be read; it is not public space either way.
_NAT64_WELL_KNOWN = ipaddress.ip_network("64:ff9b::/96")
_GLOBAL_UNICAST_V6 = ipaddress.ip_network("2000::/3")
_6TO4 = ipaddress.ip_network("2002::/16")


def reached_ipv4(address: Any) -> ipaddress.IPv4Address | None:
    """The IPv4 host an IPv6 address in use today stands for (::ffff:a.b.c.d or 64:ff9b::a.b.c.d), else None."""
    if address.version != 6:
        return None
    if address.ipv4_mapped is not None:
        return address.ipv4_mapped
    return ipaddress.IPv4Address(int(address) & 0xFFFFFFFF) if address in _NAT64_WELL_KNOWN else None


def is_public_address(address: Any) -> bool:
    """Whether a parsed address is one public unicast host, judged on the IPv4 host an IPv6 address stands for.

    `is_global` alone is not that test: it is true for 64:ff9b::10.0.0.5 (10.0.0.5 through NAT64), for the retired
    ::10.0.0.5, ::ffff:0:10.0.0.5 and fec0::/10, and, on older Python releases, for 6to4 (2002::/16).
    """
    address = reached_ipv4(address) or address
    if address.version == 6 and (address not in _GLOBAL_UNICAST_V6 or address in _6TO4):
        return False
    return address.is_global and not address.is_multicast


def is_global_unicast(value: str) -> bool:
    return is_public_address(ipaddress.ip_address(value))
