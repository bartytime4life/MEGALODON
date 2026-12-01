"""Bounded, typed detection rules using in-memory sliding windows."""

from __future__ import annotations

from collections import Counter, OrderedDict, defaultdict, deque
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
import ipaddress
from typing import Deque

from .config import DetectionSettings
from .models import DetectionResult, PacketEvent
from .validation import ValidationError


# The local-use 64:ff9b:1::/48 prefix embeds IPv4 at an operator-chosen
# length, so only the well-known prefix is unwrapped for allowlist checks.
_NAT64_WELL_KNOWN = ipaddress.ip_network("64:ff9b::/96")
SEVERITY_RANK = {"LOW": 10, "MEDIUM": 20, "HIGH": 30, "CRITICAL": 40}
MAX_FUTURE_SKEW_SECONDS = 60
_MICROSECONDS_PER_SECOND = 1_000_000
_UNIX_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
_MISSING = object()


def _datetime_microseconds(value: datetime) -> int:
    """Exact UTC microseconds; float timestamps lose ordering and cutoffs."""
    delta = value.astimezone(timezone.utc) - _UNIX_EPOCH
    return (
        (delta.days * 86_400 + delta.seconds) * _MICROSECONDS_PER_SECOND
        + delta.microseconds
    )


def _decrement_port_count(counts: Counter[int], port: int) -> None:
    current = counts.get(port)
    if current is None or current < 1:
        raise RuntimeError("port window frequency invariant violated")
    if current == 1:
        del counts[port]
    else:
        counts[port] = current - 1


@dataclass
class _WindowUndo:
    mapping: dict[str, Deque]
    source: str
    window: Deque
    original_length: int
    removed: list[tuple[int, object]]
    created: bool
    appended: bool = False

    def rollback(self) -> None:
        if self.appended:
            self.window.pop()
        for item in reversed(self.removed):
            self.window.appendleft(item)
        if len(self.window) != self.original_length:
            raise RuntimeError("window rollback invariant violated")
        if self.created and self.mapping.get(self.source) is self.window:
            self.mapping.pop(self.source, None)


@dataclass
class _PortWindowUndo:
    window_mapping: dict[str, Deque[tuple[int, int]]]
    count_mapping: dict[str, Counter[int]]
    source: str
    window: Deque[tuple[int, int]]
    counts: Counter[int]
    appended_item: tuple[int, int]
    original_length: int
    original_counts: dict[int, object]
    removed: list[tuple[int, int]]
    window_created: bool = False
    counts_created: bool = False
    appended: bool = False

    def rollback(self) -> None:
        if self.appended:
            if self.window.pop() != self.appended_item:
                raise RuntimeError("port window rollback invariant violated")
        for item in reversed(self.removed):
            self.window.appendleft(item)
        if len(self.window) != self.original_length:
            raise RuntimeError("port window rollback invariant violated")
        for port, previous in self.original_counts.items():
            if previous is _MISSING:
                self.counts.pop(port, None)
            else:
                self.counts[port] = previous  # type: ignore[assignment]
        if (
            self.window_created
            and self.window_mapping.get(self.source) is self.window
        ):
            self.window_mapping.pop(self.source, None)
        if (
            self.counts_created
            and self.count_mapping.get(self.source) is self.counts
        ):
            self.count_mapping.pop(self.source, None)


@dataclass
class PreparedDetection:
    """A bounded provisional detector result resolved after storage."""

    detector: "Detector"
    token: object
    source: str
    observed_us: int
    results: tuple[DetectionResult, ...]
    window_undos: tuple[_WindowUndo | _PortWindowUndo, ...]
    emission_undos: tuple[tuple[tuple[str, str], object], ...]
    _resolved: bool = False

    def commit(self) -> None:
        """Install the staged state once; persistence must happen first."""

        if self._resolved:
            return
        detector = self.detector
        pending = detector._pending
        if (
            pending is None
            or pending[0] is not self.token
            or pending[1] is not self
        ):
            raise RuntimeError("detector preparation token mismatch")
        detector._touch_source(self.source)
        detector.source_high_watermarks[self.source] = self.observed_us
        detector._pending = None
        self._resolved = True

    def rollback(self) -> None:
        """Undo provisional state when planning or persistence does not commit."""

        if self._resolved:
            return
        pending = self.detector._pending
        if (
            pending is None
            or pending[0] is not self.token
            or pending[1] is not self
        ):
            raise RuntimeError("detector preparation token mismatch")
        for key, previous in reversed(self.emission_undos):
            if previous is _MISSING:
                self.detector.last_emitted.pop(key, None)
            else:
                self.detector.last_emitted[key] = previous  # type: ignore[assignment]
        for undo in reversed(self.window_undos):
            undo.rollback()
        self.detector._pending = None
        self._resolved = True


def _source_key(address: str) -> str:
    """One host keeps one window, cooldown and watermark whatever its spelling."""
    # Normalized mapped forms start with ::ffff: on every supported Python.
    if address.startswith("::ffff:"):
        mapped = ipaddress.ip_address(address).ipv4_mapped
        if mapped is not None:
            return str(mapped)
    return address


# Every rule that records a cooldown; eviction drops each (rule, source) key
# directly instead of scanning the whole cooldown map.
EMITTING_RULES = ("SYN_FLOOD", "PORT_SCAN", "DNS_TUNNELING")


class Detector:
    def __init__(
        self,
        settings: DetectionSettings,
        allowlist: tuple[ipaddress._BaseNetwork, ...] = (),
        *,
        clock: Callable[[], datetime] | None = None,
    ):
        self.settings = settings
        self.allowlist = allowlist
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        # Every process-local timestamp, including undo journals, is an exact
        # integer number of UTC microseconds since the Unix epoch. Results keep
        # the original event datetime; no stored report or database shape changes.
        self.syn_windows: dict[str, Deque[tuple[int, str]]] = defaultdict(deque)
        self.port_windows: dict[str, Deque[tuple[int, int]]] = defaultdict(deque)
        self.port_counts: dict[str, Counter[int]] = defaultdict(Counter)
        self.last_emitted: dict[tuple[str, str], int] = {}
        self.source_high_watermarks: dict[str, int] = {}
        self.source_order: OrderedDict[str, None] = OrderedDict()
        self._pending: tuple[object, PreparedDetection | None] | None = None
        for field in (
            "syn_flood_window_seconds", "port_scan_window_seconds",
            "alert_cooldown_seconds",
        ):
            value = getattr(settings, field)
            if isinstance(value, bool) or not isinstance(value, int):
                raise ValueError(f"{field} must be an integer")
        if settings.syn_flood_window_seconds < 1:
            raise ValueError("syn_flood_window_seconds must be positive")
        if settings.port_scan_window_seconds < 1:
            raise ValueError("port_scan_window_seconds must be positive")
        if settings.alert_cooldown_seconds < 0:
            raise ValueError("alert_cooldown_seconds must be nonnegative")
        if settings.max_tracked_sources < 1:
            raise ValueError("max_tracked_sources must be positive")
        if settings.max_events_per_source_window < 1:
            raise ValueError("max_events_per_source_window must be positive")

    def analyze(self, event: PacketEvent) -> list[DetectionResult]:
        """Analyze and immediately commit state for compatibility callers."""

        prepared = self.prepare(event)
        prepared.commit()
        return list(prepared.results)

    def prepare(self, event: PacketEvent) -> PreparedDetection:
        """Evaluate with a bounded undo journal; the caller resolves it later.

        Detector instances are intentionally single-threaded. The service
        serializes prepare/resolve and rolls back provisional window/cooldown
        mutations unless the event's complete audit bundle commits.
        """

        if self._pending is not None:
            raise RuntimeError("detector preparation already pending")
        token = object()
        window_undos: list[_WindowUndo | _PortWindowUndo] = []
        emission_undos: list[tuple[tuple[str, str], object]] = []
        results: list[DetectionResult] = []
        source = _source_key(event.src_ip)
        now_us = _datetime_microseconds(event.observed_at)

        def can_emit(rule_id: str) -> bool:
            if rule_id not in EMITTING_RULES:
                raise RuntimeError(f"cooldown rule {rule_id} is not registered for eviction")
            key = (rule_id, source)
            previous = self.last_emitted.get(key, _MISSING)
            if (
                previous is not _MISSING
                and now_us - previous
                < self.settings.alert_cooldown_seconds * _MICROSECONDS_PER_SECOND
            ):
                return False
            emission_undos.append((key, previous))
            self.last_emitted[key] = now_us
            return True

        try:
            self._pending = (token, None)
            self.validate_event_time(event)
            if (
                event.protocol == "TCP"
                and "SYN" in event.tcp_flags
                and "ACK" not in event.tcp_flags
            ):
                syn_window = self._stage_window(
                    self.syn_windows,
                    source,
                    (now_us, event.dst_ip),
                    now_us - (
                        self.settings.syn_flood_window_seconds * _MICROSECONDS_PER_SECOND
                    ),
                    window_undos,
                )
                if len(syn_window) >= self.settings.syn_flood_threshold and can_emit(
                    "SYN_FLOOD"
                ):
                    results.append(
                        self._result(
                            event,
                            "SYN_FLOOD",
                            "HIGH",
                            f"{len(syn_window)} TCP SYN packets from one source in {self.settings.syn_flood_window_seconds}s",
                            {
                                "count": len(syn_window),
                                "threshold": self.settings.syn_flood_threshold,
                                "window_seconds": self.settings.syn_flood_window_seconds,
                            },
                        )
                    )

            # ACK-bearing replies target changing client ports, not necessarily
            # listening services. Reset replies carry no probe intent either.
            # Keep SYN, FIN, Xmas and flagless candidates; ACK-only probing needs
            # a separate stateful sensor to distinguish it from normal traffic.
            if (event.protocol == "TCP" and event.dst_port is not None
                    and not event.tcp_flags.intersection({"ACK", "RST"})):
                _, port_counts = self._stage_port_window(
                    source,
                    (now_us, event.dst_port),
                    now_us - (
                        self.settings.port_scan_window_seconds * _MICROSECONDS_PER_SECOND
                    ),
                    window_undos,
                )
                distinct_port_count = len(port_counts)
                if (
                    distinct_port_count >= self.settings.port_scan_distinct_ports
                    and can_emit("PORT_SCAN")
                ):
                    results.append(
                        self._result(
                            event,
                            "PORT_SCAN",
                            "MEDIUM",
                            f"{distinct_port_count} destination ports targeted in {self.settings.port_scan_window_seconds}s",
                            {
                                "distinct_ports": distinct_port_count,
                                "threshold": self.settings.port_scan_distinct_ports,
                                "window_seconds": self.settings.port_scan_window_seconds,
                            },
                        )
                    )

            if (
                event.protocol in {"DNS", "UDP"}
                and event.dns_query_length is not None
                and event.dns_query_length >= self.settings.dns_query_length
                and can_emit("DNS_TUNNELING")
            ):
                results.append(
                    self._result(
                        event,
                        "DNS_TUNNELING",
                        "CRITICAL",
                        f"DNS query metadata length {event.dns_query_length} exceeds the configured threshold",
                        {
                            "dns_query_length": event.dns_query_length,
                            "threshold": self.settings.dns_query_length,
                        },
                    )
                )

            prepared = PreparedDetection(
                detector=self,
                token=token,
                source=source,
                observed_us=now_us,
                results=tuple(results),
                window_undos=tuple(window_undos),
                emission_undos=tuple(emission_undos),
            )
            self._pending = (token, prepared)
            return prepared
        except BaseException:
            for key, previous in reversed(emission_undos):
                if previous is _MISSING:
                    self.last_emitted.pop(key, None)
                else:
                    self.last_emitted[key] = previous  # type: ignore[assignment]
            for undo in reversed(window_undos):
                undo.rollback()
            if self._pending is not None and self._pending[0] is token:
                self._pending = None
            raise

    @property
    def _pending_token(self) -> object | None:
        return None if self._pending is None else self._pending[0]

    def rollback_pending(self) -> bool:
        """Rollback the detector-owned handle when a caller lost its return value."""

        pending = self._pending
        if pending is None:
            return False
        prepared = pending[1]
        if prepared is None:
            raise RuntimeError("detector preparation handle unavailable")
        prepared.rollback()
        return True

    def _stage_window(
        self,
        mapping: dict[str, Deque],
        source: str,
        item: tuple[int, object],
        cutoff_us: int,
        undo_log: list[_WindowUndo | _PortWindowUndo],
    ) -> Deque:
        created = source not in mapping
        if created:
            window = deque()
        else:
            window = mapping[source]
        undo = _WindowUndo(
            mapping=mapping,
            source=source,
            window=window,
            original_length=len(window),
            removed=[],
            created=created,
        )
        undo_log.append(undo)
        if created:
            mapping[source] = window
        self._stage_append(undo, item)
        # Keep an event exactly on the inclusive cutoff.
        while window and window[0][0] < cutoff_us:
            self._stage_deque_removal(undo)
        while len(window) > self.settings.max_events_per_source_window:
            self._stage_deque_removal(undo)
        return window

    @staticmethod
    def _stage_append(
        undo: _WindowUndo | _PortWindowUndo, item: tuple[int, object]
    ) -> None:
        before = len(undo.window)
        try:
            undo.window.append(item)
            undo.appended = True
        except BaseException as exc:
            after = len(undo.window)
            if after == before + 1:
                undo.appended = True
            elif after != before:
                raise RuntimeError("window append invariant violated") from exc
            raise

    @staticmethod
    def _stage_deque_removal(undo: _WindowUndo | _PortWindowUndo) -> None:
        item = undo.window[0]
        before_window = len(undo.window)
        before_journal = len(undo.removed)
        try:
            undo.removed.append(item)
            removed = undo.window.popleft()
            if removed != item:
                raise RuntimeError("window removal invariant violated")
        except BaseException as exc:
            after_window = len(undo.window)
            if after_window == before_window:
                while len(undo.removed) > before_journal:
                    undo.removed.pop()
            elif after_window != before_window - 1:
                raise RuntimeError("window removal invariant violated") from exc
            raise

    def _stage_port_window(
        self,
        source: str,
        item: tuple[int, int],
        cutoff_us: int,
        undo_log: list[_WindowUndo | _PortWindowUndo],
    ) -> tuple[Deque[tuple[int, int]], Counter[int]]:
        window_missing = source not in self.port_windows
        counts_missing = source not in self.port_counts
        window = deque() if window_missing else self.port_windows[source]
        counts = Counter() if counts_missing else self.port_counts[source]
        if counts_missing and len(window) != 0:
            raise RuntimeError("port window frequency invariant violated")
        if window_missing and len(counts) != 0:
            raise RuntimeError("port window frequency invariant violated")

        undo = _PortWindowUndo(
            window_mapping=self.port_windows,
            count_mapping=self.port_counts,
            source=source,
            window=window,
            counts=counts,
            appended_item=item,
            original_length=len(window),
            original_counts={},
            removed=[],
            window_created=window_missing,
            counts_created=counts_missing,
        )
        undo_log.append(undo)
        if window_missing:
            self.port_windows[source] = window
        if counts_missing:
            self.port_counts[source] = counts

        self._stage_append(undo, item)
        self._remember_port_count(undo, item[1])
        counts[item[1]] += 1
        # Match the SYN window's inclusive cutoff.
        while window and window[0][0] < cutoff_us:
            self._stage_port_removal(undo)
        while len(window) > self.settings.max_events_per_source_window:
            self._stage_port_removal(undo)
        return window, counts

    @staticmethod
    def _stage_port_removal(undo: _PortWindowUndo) -> None:
        port = undo.window[0][1]
        if undo.counts.get(port, 0) < 1:
            raise RuntimeError("port window frequency invariant violated")
        Detector._stage_deque_removal(undo)
        Detector._remember_port_count(undo, port)
        _decrement_port_count(undo.counts, port)

    @staticmethod
    def _remember_port_count(undo: _PortWindowUndo, port: int) -> None:
        if port not in undo.original_counts:
            undo.original_counts[port] = undo.counts.get(port, _MISSING)

    def validate_event_time(self, event: PacketEvent) -> None:
        """Reject future and per-source reordered records before state changes."""
        observed_us = _datetime_microseconds(event.observed_at)
        current = self.clock()
        if current.tzinfo is None or current.utcoffset() is None:
            raise RuntimeError("detector clock must be timezone-aware")
        current_us = _datetime_microseconds(current)
        if observed_us > (
            current_us + MAX_FUTURE_SKEW_SECONDS * _MICROSECONDS_PER_SECOND
        ):
            raise ValidationError("event timestamp exceeds allowed future skew")
        previous = self.source_high_watermarks.get(_source_key(event.src_ip))
        if previous is not None and observed_us < previous:
            raise ValidationError("event timestamp precedes source high watermark")

    def _result(
        self,
        event: PacketEvent,
        rule_id: str,
        severity: str,
        message: str,
        evidence: dict[str, int | str],
    ) -> DetectionResult:
        suppressed_reason = None
        source = ipaddress.ip_address(event.src_ip)
        forms = [source]
        if source.version == 6:
            if source.ipv4_mapped:
                # An IPv4-mapped source (::ffff:a.b.c.d) is the same IPv4 host.
                forms.append(source.ipv4_mapped)
            elif source in _NAT64_WELL_KNOWN:
                # RFC 6052 well-known prefix: the low 32 bits are the IPv4 host.
                forms.append(ipaddress.IPv4Address(int(source) & 0xFFFFFFFF))
        if any(form in network for form in forms for network in self.allowlist):
            suppressed_reason = "source_allowlisted"
        return DetectionResult(
            detected_at=event.observed_at,
            rule_id=rule_id,
            severity=severity,
            src_ip=event.src_ip,
            dst_ip=event.dst_ip,
            message=message,
            evidence=evidence,
            recommendation="ALERT",
            suppressed_reason=suppressed_reason,
        )

    def _touch_source(self, source: str) -> None:
        self.source_order.pop(source, None)
        self.source_order[source] = None
        while len(self.source_order) > self.settings.max_tracked_sources:
            evicted, _ = self.source_order.popitem(last=False)
            self.syn_windows.pop(evicted, None)
            self.port_windows.pop(evicted, None)
            self.port_counts.pop(evicted, None)
            self.source_high_watermarks.pop(evicted, None)
            for rule_id in EMITTING_RULES:
                self.last_emitted.pop((rule_id, evicted), None)
