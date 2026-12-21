"""Operator-supplied local IP/CIDR and domain indicator watchlist. No fetch, no feed, no verdict.

Format (UTF-8 text, one indicator per line)::

    # comment lines and blank lines are ignored
    198.51.100.7            # optional label shown with the finding
    203.0.113.0/24          # known scanner range
    2001:db8:dead::/48
    evil.example            # domain: also matches every subdomain
    ja3:72a589da586844d7f0818ce684948eea   # TLS client fingerprint (JA3 or ja4:...)
    flow:198.51.100.27,8443,tcp            # one service: address, port and protocol together

A ``flow:`` indicator matches only a contact with that exact address on that
port over that protocol (``tcp`` or ``udp``), as a MISP ``ip-port`` object
means it: the same address on another port, or the same port over another
protocol, is a near miss and is not reported.

The file must be an owner-private regular file (no symlink, not group- or
world-writable) because a watchlist decides which addresses are flagged.
Networks broader than IPv4 /8 or IPv6 /16 are refused so that a mistaken
``0.0.0.0/0`` cannot flag every event. Matching is longest-prefix first.
An address in the NAT64 well-known prefix ``64:ff9b::/96`` also matches the
IPv4 indicators for the host in its last 32 bits.
Domain indicators need at least two labels (a bare ``com`` is refused) and
match the name itself and every subdomain; they apply to DNS query names,
which are read only when ``[threat_detection] dns_names`` is enabled.

``stix_indicators`` converts only whole-pattern IP/CIDR and domain-name
equality comparisons (alone or joined by ``OR``) from a digest-pinned STIX 2.1
bundle (read by :mod:`megalodon.threat_context`); every other pattern is
counted as skipped and is never evaluated.
"""

from __future__ import annotations

from datetime import datetime, timezone
import ipaddress
import os
import re
import stat
import tempfile
import unicodedata
from typing import Iterable

from .validation import ValidationError, parse_dns_name, parse_ja3, parse_ja4

MAX_WATCHLIST_BYTES = 8 * 1024 * 1024
MAX_INDICATORS = 200_000
MAX_LABEL_CHARS = 64
MIN_PREFIX = {4: 8, 6: 16}
# The local-use 64:ff9b:1::/48 embeds IPv4 at an operator-chosen length, so only the well-known prefix is
# unwrapped, as the detector's allowlist does.
NAT64_WELL_KNOWN = ipaddress.ip_network("64:ff9b::/96")
SEVERITIES = ("LOW", "MEDIUM", "HIGH", "CRITICAL")

_LABEL_SAFE = re.compile(r"[^\w .,:;/@()+\-\[\]#]")
_COMPARISON = r"(ipv4-addr|ipv6-addr|domain-name):value\s*=\s*'([0-9A-Za-z_:./-]{2,253})'"
_STIX_PATTERN = re.compile(
    r"\[\s*" + _COMPARISON + r"(?:\s+OR\s+" + _COMPARISON + r")*\s*\]"
)
_STIX_PART = re.compile(_COMPARISON)


def _label(text: str) -> str:
    text = unicodedata.normalize("NFKC", text).strip()
    text = "".join(ch for ch in text if ch.isprintable())
    return _LABEL_SAFE.sub("", text)[:MAX_LABEL_CHARS].strip()


def parse_domain(text: str) -> str:
    """A domain indicator with at least two labels; a bare TLD would match too much."""
    try:
        name = parse_dns_name(text)
    except ValidationError:
        raise ValidationError("invalid indicator") from None
    if "." not in name:
        raise ValidationError("domain indicator needs at least two labels")
    return name


def parse_flow(text: str) -> tuple[str, str]:
    """`ADDRESS,PORT,PROTOCOL` (after `flow:`) as ("flow", canonical text); one address, not a network."""
    parts = text.split(",")
    if len(parts) != 3:
        raise ValidationError("flow indicator must be flow:ADDRESS,PORT,tcp|udp")
    address, port, protocol = (part.strip() for part in parts)
    try:
        parsed = ipaddress.ip_address(address)
    except ValueError:
        raise ValidationError("flow indicator needs one IP address") from None
    if parsed.version == 6 and parsed.ipv4_mapped is not None:
        parsed = parsed.ipv4_mapped
    if not port.isascii() or not port.isdigit() or not 1 <= int(port) <= 65535:
        raise ValidationError("flow indicator port must be 1 to 65535")
    if protocol.lower() not in {"tcp", "udp"}:
        raise ValidationError("flow indicator protocol must be tcp or udp")
    return ("flow", f"{parsed},{int(port)},{protocol.lower()}")


def parse_any(text: str):
    """An IP/CIDR network, a ja3:/ja4: TLS fingerprint, a flow: address-port-protocol tuple, or a domain name."""
    lowered = text.lower()
    if lowered.startswith("flow:"):
        return parse_flow(text[5:])
    for kind, parse in (("ja3", parse_ja3), ("ja4", parse_ja4)):
        if lowered.startswith(kind + ":"):
            try:
                return (kind, parse(lowered[len(kind) + 1:]))
            except ValidationError:
                raise ValidationError(f"invalid {kind.upper()} fingerprint") from None
    if ":" in text or "/" in text or text.replace(".", "").isdigit():
        return parse_indicator(text)
    return parse_domain(text)


def parse_indicator(text: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    """One IP or CIDR; IPv4-mapped IPv6 is folded to IPv4; broad networks refused."""
    if "%" in text:
        raise ValidationError("zone identifiers are not accepted")
    try:
        network = ipaddress.ip_network(text, strict=False)
    except ValueError:
        raise ValidationError("invalid indicator") from None
    if network.version == 6 and network.prefixlen >= 96:
        mapped = network.network_address.ipv4_mapped
        if mapped is not None:
            network = ipaddress.ip_network((mapped, network.prefixlen - 96))
    if network.prefixlen < MIN_PREFIX[network.version]:
        raise ValidationError(
            f"indicator broader than /{MIN_PREFIX[network.version]} is refused"
        )
    return network


class Watchlist:
    """Immutable after construction; lookups are O(distinct prefix lengths)."""

    def __init__(
        self,
        entries: Iterable[tuple[ipaddress._BaseNetwork, str]] = (),
        *,
        severity: str = "HIGH",
        source: str = "memory",
    ) -> None:
        if severity not in SEVERITIES:
            raise ValidationError("watchlist severity must be LOW, MEDIUM, HIGH or CRITICAL")
        self.severity = severity
        self.source = source
        self._tables: dict[tuple[int, int], dict[int, tuple[str, str]]] = {}
        self._domains: dict[str, str] = {}
        self._fingerprints: dict[tuple[str, str], str] = {}
        self._flows: dict[tuple[str, int, str], str] = {}
        count = 0
        for network, label in entries:
            if isinstance(network, tuple) and network[0] == "flow":
                address, port, protocol = network[1].split(",")
                key = (address, int(port), protocol)
                if key not in self._flows:
                    count += 1
                    if count > MAX_INDICATORS:
                        raise ValidationError(f"watchlist exceeds {MAX_INDICATORS} indicators")
                self._flows[key] = label
                continue
            if isinstance(network, tuple):
                if network not in self._fingerprints:
                    count += 1
                    if count > MAX_INDICATORS:
                        raise ValidationError(f"watchlist exceeds {MAX_INDICATORS} indicators")
                self._fingerprints[network] = label
                continue
            if isinstance(network, str):
                if network not in self._domains:
                    count += 1
                    if count > MAX_INDICATORS:
                        raise ValidationError(f"watchlist exceeds {MAX_INDICATORS} indicators")
                self._domains[network] = label
                continue
            table = self._tables.setdefault((network.version, network.prefixlen), {})
            key = int(network.network_address)
            if key not in table:
                count += 1
                if count > MAX_INDICATORS:
                    raise ValidationError(f"watchlist exceeds {MAX_INDICATORS} indicators")
            table[key] = (network.with_prefixlen if network.num_addresses > 1
                          else str(network.network_address), label)
        self._count = count
        # Longest prefix first so the most specific label wins.
        self._order = sorted(self._tables, key=lambda item: (item[0], -item[1]))

    def __len__(self) -> int:
        return self._count

    def match(self, address: str) -> tuple[str, str] | None:
        parsed = ipaddress.ip_address(address)
        if parsed.version == 6 and parsed.ipv4_mapped is not None:
            parsed = parsed.ipv4_mapped
        forms = [parsed]
        if parsed in NAT64_WELL_KNOWN:
            # On an IPv6-only network with NAT64 (RFC 6052's well-known prefix), an IPv4 host is reached at
            # 64:ff9b::a.b.c.d: its low 32 bits. An IPv6 indicator is tried first, then that IPv4 host.
            forms.append(ipaddress.IPv4Address(int(parsed) & 0xFFFFFFFF))
        for form in forms:
            value = int(form)
            width = 32 if form.version == 4 else 128
            for version, prefix in self._order:
                if version != form.version:
                    continue
                masked = value >> (width - prefix) << (width - prefix)
                hit = self._tables[(version, prefix)].get(masked)
                if hit is not None:
                    return hit
        return None

    @property
    def has_flows(self) -> bool:
        return bool(self._flows)

    def match_flow(self, address: str, port: int | None, protocol: str | None,
                   tcp_flags=()) -> tuple[str, str] | None:
        """The flow: indicator for exactly this address, port and protocol, if one is listed. A DNS event rides
        UDP unless it carries TCP flags (DNS over TCP). On NAT64 an IPv4 flow also matches 64:ff9b::a.b.c.d."""
        if not self._flows or port is None or protocol is None:
            return None
        name = protocol.upper()
        if name == "DNS":
            kind = "tcp" if tcp_flags else "udp"
        else:
            kind = {"TCP": "tcp", "UDP": "udp"}.get(name)
        if kind is None:
            return None
        parsed = ipaddress.ip_address(address)
        if parsed.version == 6 and parsed.ipv4_mapped is not None:
            parsed = parsed.ipv4_mapped
        forms = [parsed]
        if parsed in NAT64_WELL_KNOWN:
            forms.append(ipaddress.IPv4Address(int(parsed) & 0xFFFFFFFF))
        for form in forms:
            label = self._flows.get((str(form), int(port), kind))
            if label is not None:
                return f"flow:{form},{int(port)},{kind}", label
        return None

    @property
    def has_domains(self) -> bool:
        return bool(self._domains)

    @property
    def has_fingerprints(self) -> bool:
        return bool(self._fingerprints)

    def match_fingerprint(self, kind: str, value: str | None) -> tuple[str, str] | None:
        if value is None:
            return None
        label = self._fingerprints.get((kind, value))
        return None if label is None else (f"{kind}:{value}", label)

    def match_domain(self, name: str) -> tuple[str, str] | None:
        """Most specific domain indicator covering ``name`` (itself or a parent)."""
        if not self._domains:
            return None
        labels = name.lower().removesuffix(".").split(".")
        for start in range(len(labels) - 1):
            candidate = ".".join(labels[start:])
            label = self._domains.get(candidate)
            if label is not None:
                return candidate, label
        return None

    def summary(self) -> dict[str, object]:
        by_version = {4: 0, 6: 0}
        for (version, _), table in self._tables.items():
            by_version[version] += len(table)
        return {
            "schema": "megalodon-watchlist-summary-v1",
            "indicators": self._count,
            "ipv4": by_version[4],
            "ipv6": by_version[6],
            "domains": len(self._domains),
            "tls_fingerprints": len(self._fingerprints),
            "flows": len(self._flows),
            "prefix_lengths": len(self._tables),
            "severity": self.severity,
            "network_access_performed": False,
        }


def parse_lines(lines: Iterable[str]) -> list[tuple[ipaddress._BaseNetwork, str]]:
    entries = []
    for number, raw in enumerate(lines, start=1):
        text, _, comment = raw.partition("#")
        text = text.strip()
        if not text:
            continue
        if len(text.split()) != 1:
            raise ValidationError(f"watchlist line {number}: one indicator per line")
        try:
            entries.append((parse_any(text), _label(comment)))
        except ValidationError as exc:
            raise ValidationError(f"watchlist line {number}: {exc}") from None
    return entries


def _read_private(path: str) -> bytes:
    # O_NONBLOCK: a FIFO without a writer must be refused, not waited on.
    flags = (os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
             | getattr(os, "O_NONBLOCK", 0))
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise ValidationError(f"watchlist cannot be opened: {exc.strerror}") from None
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode):
            raise ValidationError("watchlist must be a regular file")
        if info.st_uid != os.geteuid():
            raise ValidationError("watchlist must be owned by the current user")
        if info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise ValidationError("watchlist must not be group- or world-writable")
        if info.st_size > MAX_WATCHLIST_BYTES:
            raise ValidationError("watchlist exceeds the 8 MiB limit")
        chunks, total = [], 0
        while True:
            chunk = os.read(descriptor, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_WATCHLIST_BYTES:
                raise ValidationError("watchlist exceeds the 8 MiB limit")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(descriptor)


def watchlist_lines(text: str) -> list[str]:
    """A watchlist file's lines: each ends at \\n, \\r or \\r\\n only. splitlines would also end one at characters
    an editor shows inside a line (U+2028, \\x0c, ...), and text after one in a comment would become an indicator."""
    return re.split(r"\r\n|\r|\n", text)


def load_watchlist(path: str | os.PathLike[str], *, severity: str = "HIGH") -> Watchlist:
    raw = _read_private(os.fspath(path))
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise ValidationError("watchlist must be UTF-8 text") from None
    return Watchlist(parse_lines(watchlist_lines(text)), severity=severity, source="file")


def stix_indicators(
    objects: Iterable[object], *, now: datetime | None = None,
) -> tuple[list[tuple[ipaddress._BaseNetwork, str]], dict[str, int]]:
    """Convert inert STIX indicator objects; nothing outside IP/domain equality is evaluated."""
    now = now or datetime.now(timezone.utc)
    entries: list[tuple[ipaddress._BaseNetwork, str]] = []
    counts = {"converted": 0, "skipped_pattern": 0, "skipped_revoked": 0,
              "skipped_expired": 0, "skipped_invalid": 0}
    for item in objects:
        if not hasattr(item, "get") or item.get("type") != "indicator":
            continue
        if item.get("revoked") is True:
            counts["skipped_revoked"] += 1
            continue
        until = item.get("valid_until")
        if isinstance(until, str):
            try:
                if datetime.fromisoformat(until.replace("Z", "+00:00")) <= now:
                    counts["skipped_expired"] += 1
                    continue
            except ValueError:
                counts["skipped_invalid"] += 1
                continue
        pattern = item.get("pattern")
        if item.get("pattern_type") != "stix" or not isinstance(pattern, str) \
                or _STIX_PATTERN.fullmatch(pattern.strip()) is None:
            counts["skipped_pattern"] += 1
            continue
        label = _label(str(item.get("name") or item.get("id") or "stix indicator"))
        parts = []
        try:
            for kind, value in _STIX_PART.findall(pattern):
                if kind == "domain-name":
                    parts.append(parse_domain(value))
                    continue
                network = parse_indicator(value)
                if network.version != (4 if kind == "ipv4-addr" else 6):
                    raise ValidationError("address family mismatch")
                parts.append(network)
        except ValidationError:
            counts["skipped_invalid"] += 1
            continue
        entries.extend((network, label) for network in parts)
        counts["converted"] += 1
    return entries, counts


def render(entries: Iterable[tuple[ipaddress._BaseNetwork, str]], header: str) -> str:
    lines = [f"# {_label(header)}"]
    seen: set[str] = set()
    for network, label in entries:
        if isinstance(network, tuple):
            text = f"{network[0]}:{network[1]}"
        elif isinstance(network, str):
            text = network
        else:
            text = network.with_prefixlen if network.num_addresses > 1 else str(network.network_address)
        if text in seen:
            continue
        seen.add(text)
        lines.append(f"{text}  # {label}" if label else text)
    return "\n".join(lines) + "\n"


def write_private(path: str | os.PathLike[str], text: str, *, replace: bool = False) -> None:
    """Atomic owner-private (0600) write; refuses to overwrite unless asked."""
    target = os.fspath(path)
    if os.path.lexists(target) and not replace:
        raise ValidationError("watchlist output exists; pass --replace to overwrite")
    directory = os.path.dirname(os.path.abspath(target))
    handle, temporary = tempfile.mkstemp(prefix=".watchlist-", dir=directory)
    try:
        os.fchmod(handle, 0o600)
        with os.fdopen(handle, "w", encoding="utf-8") as stream:
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, target)
    except BaseException:
        if os.path.exists(temporary):
            os.unlink(temporary)
        raise
