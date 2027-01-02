"""Local dashboard. Telemetry routes are read-only.

HUD mode also serves a cached tool heartbeat and an inert recipe catalog.
Explicitly enabled, non-root Linux tool management requires a per-launch
operator token before fixed installation or service-start recipes can run.
The separate support-start action is available in a non-root Linux HUD with
a same-origin action nonce and a fixed plan; it cannot install or reconfigure.
Desktop-app launch actions use the per-launch operator token.

The presentation constants live in ``dashboard_assets``; this module retains the
public Python API and the security boundary for every HTTP route.
"""

from __future__ import annotations

from . import execution_boundary

from collections import OrderedDict
import base64
import binascii
from datetime import datetime, timezone
from functools import cached_property
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer as _ThreadingHTTPServer
from ipaddress import AddressValueError, IPv4Address
import hmac
import io
import json
import os
import re
import sqlite3
import signal
import socket
import struct
from pathlib import Path
import sys
from threading import BoundedSemaphore, Lock, Thread, current_thread, main_thread
from typing import Any, Callable, Protocol
from urllib.parse import parse_qs, urlparse
import webbrowser
import secrets
import time

from .build_identity import PACKAGE_DIGEST
from .dashboard_assets import INDEX_HTML, DASHBOARD_CSS, DASHBOARD_JS
from .dashboard_signin import SIGNIN_HTML, SIGNIN_CSS, SIGNIN_JS, sign_in_html
from .dashboard_action_plane import ACTION_PRESETS
from .dashboard_commands import local_account_commands, local_companion_command, local_hud_launch, local_python_lifecycle
from .dashboard_checks import LocalChecks, LocalCheckBusy, CHECK_CACHE_SECONDS
from .tool_heartbeat import Heartbeat, HeartbeatBusy, HEARTBEAT_CACHE_SECONDS
from .tool_installer import ACTIONS as INSTALL_ACTIONS, Installer, InstallBusy, InstallUnavailable, INSTALLABLES, catalog as install_catalog
from .support_apps import (
    SupportAppBusy,
    SupportAppLaunchFailed,
    SupportAppLauncher,
    SupportAppUnavailable,
)
from .hub import integration_plan
from .hud_password import PasswordVerifier
from .qwen_advisory import QwenAdvisoryResult, validated_qwen_result
from .config import AISettings, BlockingSettings
from .reference import IanaBundle, ReferenceDataError, load_iana
from .storage import StorageSchemaError
from .suricata_projection import MAX_RESPONSE_BYTES as MAX_SURICATA_RESPONSE_BYTES, read_suricata_projection
from .offline_locations import OfflineLocations, validate_lookup_ips, unconfigured as unconfigured_locations
from .companion_automation import CompanionAutomation, CompanionConfig
from .support_startup import SupportApps, SupportBusy
from .support_config import SupportConfiguration, ConfigBusy
from .guardian_view import GuardianScreen
from .host_checks_view import HostChecks
from . import ways_in as ways_in_view
from .host_telemetry import HostTelemetry


MIN_REFRESH_SECONDS = 2
MAX_REFRESH_SECONDS = 300
MAX_EVENT_LIMIT = 200
DEFAULT_INGESTION_RUN_LIMIT = 8
MAX_INGESTION_RUN_LIMIT = 25
MAX_INGESTION_RUN_RESPONSE_BYTES = 32 * 1024
DASHBOARD_EVENT_FIELDS = ("detected_at", "rule_id", "severity", "src_ip", "message")
MAX_DASHBOARD_QUERY_LENGTH = 256
MAX_INTEGRATION_WORKFLOWS = 12
MAX_INTEGRATION_RESPONSE_BYTES = 32 * 1024
MAX_INTEGRATION_FIELD_LENGTH = 512
MAX_REFERENCE_QUERY_LENGTH = 256
MAX_REFERENCE_RESPONSE_BYTES = 64 * 1024
MAX_REFERENCE_CACHE_ENTRIES = 16
MAX_REFERENCE_MATCHES = 8
MAX_ADVISORY_RESPONSE_BYTES = 8 * 1024
REFERENCE_BUNDLE_VERSION = "v1"
REFERENCE_WARNING = (
    "Registration is analyst context, not proof of what was observed or whether an endpoint "
    "is safe or malicious."
)


_PROC_NET_TCP = "/proc/net/tcp"
_PROC_NET_TCP6 = "/proc/net/tcp6"
_PROC_NET_TCP_MAX_BYTES = 16 * 1024 * 1024
# Cookies are not port-scoped, so other local apps on 127.0.0.1 (for example a
# notebook server) share this header. Bound it like a common server header limit.
MAX_COOKIE_HEADER_BYTES = 8 * 1024


def _proc_tcp_address(address: tuple[str, int], *, ipv4_mapped: bool = False) -> str:
    """Render IPv4 or its IPv6-mapped form as procfs native-endian 32-bit words."""
    host, port = address[0], address[1]
    if type(port) is not int or not 0 <= port <= 0xFFFF:
        raise ValueError("invalid TCP port")
    raw = socket.inet_aton(host)
    if ipv4_mapped:
        raw = bytes(10) + b"\xff\xff" + raw
    words = struct.unpack("=4I" if ipv4_mapped else "=I", raw)
    return "".join(f"{word:08X}" for word in words) + f":{port:04X}"


def loopback_peer_uid(client_address: tuple[str, int], server_address: tuple[str, int],
                      *, table: str = _PROC_NET_TCP, table6: str = _PROC_NET_TCP6) -> int | None:
    """Return the account that owns the connecting socket, or None when it cannot be proven.

    Loopback TCP carries no caller identity, so read the client end of this exact
    connection from the network namespace's IPv4 table, then its IPv6 table for
    mapped clients. Both scans share one byte budget; each read is bounded before
    allocation. Any read, parse or bound failure, or a missing row, yields None.
    """
    try:
        consumed = 0
        for path, mapped in ((table, False), (table6, True)):
            local = _proc_tcp_address(client_address, ipv4_mapped=mapped)
            remote = _proc_tcp_address(server_address, ipv4_mapped=mapped)
            with open(path, "rb") as handle:
                number = 0
                while line := handle.readline(_PROC_NET_TCP_MAX_BYTES - consumed + 1):
                    consumed += len(line)
                    if consumed > _PROC_NET_TCP_MAX_BYTES:
                        return None
                    fields = line.decode("ascii").split()
                    is_header = number == 0
                    number += 1
                    if is_header or len(fields) < 8 or fields[1] != local or fields[2] != remote:
                        continue
                    return int(fields[7]) if fields[7].isdecimal() else None
    except (OSError, ValueError, TypeError, IndexError, struct.error):
        return None
    return None


class ThreadingHTTPServer(_ThreadingHTTPServer):
    """Bound the loopback server before HTTP headers reach the handler."""

    max_connections = 32
    request_queue_size = 32
    request_timeout_seconds = 2
    # Linux exposes the client socket's owner; other platforms keep the documented
    # same-host boundary until they have an equivalent proof.
    require_same_account_peer = sys.platform.startswith("linux")
    # On Windows, SO_REUSEADDR lets a second program bind a port another one is already serving.
    allow_reuse_address = sys.platform != "win32"

    def verify_request(self, request, client_address) -> bool:
        """Serve only connections opened by this account; refuse before reading any bytes."""
        if not self.require_same_account_peer:
            return True
        return loopback_peer_uid(client_address, self.server_address) == os.geteuid()

    def __init__(self, server_address: tuple[str, int], handler: type[BaseHTTPRequestHandler]) -> None:
        self._connection_slots = BoundedSemaphore(self.max_connections)
        super().__init__(server_address, handler)

    def server_bind(self) -> None:
        if sys.platform == "win32":
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        if sys.platform != "darwin":
            super().server_bind()
            return
        # HTTPServer.server_bind calls socket.getfqdn after binding, even for
        # a numeric loopback address. Avoid an unnecessary resolver dependency
        # on Mac; serve() already admits the numeric loopback host.
        from socketserver import TCPServer
        TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]

    def get_request(self):
        connection, address = super().get_request()
        try:
            connection.settimeout(self.request_timeout_seconds)
        except OSError:
            connection.close()
            raise
        return connection, address

    def process_request(self, request, client_address) -> None:
        if not self._connection_slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._connection_slots.release()
            self.shutdown_request(request)
            raise

    def process_request_thread(self, request, client_address) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._connection_slots.release()


class DashboardReader(Protocol):
    def summary(self) -> dict[str, Any]: ...

    def recent(self, limit: int = 50) -> list[dict[str, Any]]: ...

    def ingestion_runs(
        self, limit: int = DEFAULT_INGESTION_RUN_LIMIT, *, source: str | None = None
    ) -> list[dict[str, Any]]: ...

    def traffic(self) -> dict[str, Any]: ...


class UnconfiguredDashboardReader:
    """A missing source is unavailable, never an empty/healthy database."""

    def __init__(self, path: Path | None = None):
        self.path = path

    def _read(self, method, *args, **kwargs):
        if self.path is None:
            raise StorageSchemaError("DASHBOARD_STORE:NO_DATABASE")
        from .dashboard_traffic import TrafficDashboardStore
        with TrafficDashboardStore(self.path) as reader:
            return getattr(reader, method)(*args, **kwargs)

    def summary(self) -> dict[str, Any]:
        return self._read("summary")

    def recent(self, limit: int = 50) -> list[dict[str, Any]]:
        return self._read("recent", limit)

    def ingestion_runs(self, limit: int = DEFAULT_INGESTION_RUN_LIMIT, *, source: str | None = None) -> list[dict[str, Any]]:
        return self._read("ingestion_runs", limit, source=source)

    def traffic(self) -> dict[str, Any]:
        return self._read("traffic")

    def traffic_history(self, **kwargs):
        return self._read("traffic_history", **kwargs)


def setup_snapshot(*, inspect_tools: bool = False, source_available: bool = True) -> bytes:
    """One startup check, never a request-triggered probe or tool execution."""
    from .readiness import local_readiness_report, MAX_REPORT_BYTES
    from .runtime_status import runtime_report

    report = local_readiness_report() if inspect_tools else None
    runtime = runtime_report() if inspect_tools else None
    payload = json.dumps({
        "schema": "dashboard-setup-v2",
        "source_status": "connected" if source_available else "not_configured",
        "readiness": report,
        "runtime": runtime,
    }, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    if len(payload) > (MAX_REPORT_BYTES * 2) + 1024:
        raise ValueError("dashboard setup response exceeds limit")
    return payload


class ReferenceLookupError(ValueError):
    """A fixed, path-free diagnostic for the dashboard reference surface."""


def suricata_snapshot(database_path: str | Path | None) -> bytes:
    """Own one optional startup projection; HTTP requests never reopen the store."""
    projection = read_suricata_projection(database_path)
    try:
        encoded = json.dumps(
            projection, sort_keys=True, separators=(",", ":"), allow_nan=False
        ).encode()
        if len(encoded) > MAX_SURICATA_RESPONSE_BYTES:
            raise ValueError
    except (TypeError, ValueError, OverflowError):
        # An optional projection must never prevent core telemetry startup.
        projection = read_suricata_projection(None)
        projection.update(status="unavailable", failure_code="RESPONSE_LIMIT")
        encoded = json.dumps(projection, sort_keys=True, separators=(",", ":")).encode()
    return encoded


def advisory_receipt_snapshot(
    value: QwenAdvisoryResult | None,
) -> dict[str, object] | None:
    """Validate and own one display-only Qwen result before server startup."""
    if value is None:
        return None
    try:
        receipt = validated_qwen_result(value).to_dict()
        owned = json.loads(
            json.dumps(
                receipt,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=True,
                allow_nan=False,
            )
        )
        envelope = {
            "schema": "dashboard-advisory-receipt-v1",
            "available": True,
            "receipt": owned,
        }
        encoded = json.dumps(
            envelope, sort_keys=True, separators=(",", ":"), allow_nan=False
        ).encode()
        if len(encoded) > MAX_ADVISORY_RESPONSE_BYTES:
            raise ValueError
    except (KeyError, MemoryError, OverflowError, TypeError, ValueError):
        raise ValueError("dashboard advisory receipt is invalid") from None
    return owned


class ReferenceLibrary:
    """A verified, immutable-in-process view of the bundled IANA snapshot.

    The bundle is loaded once, never refreshed from the network, and only a
    small LRU-like cache of exact manual lookups is retained. The cache is a
    performance detail, not a persistence or detection store.
    """

    def __init__(self, bundle: IanaBundle | Any | None = None, *, failure: str | None = None) -> None:
        if bundle is not None and failure is not None:
            raise ValueError("reference bundle and failure are mutually exclusive")
        self._bundle = bundle
        self._failure = failure
        self._cache: OrderedDict[tuple[str, str, int], bytes] = OrderedDict()
        self._lock = Lock()

    @classmethod
    def load(cls) -> "ReferenceLibrary":
        try:
            return cls(load_iana())
        except ReferenceDataError as exc:
            # Only the fixed resource-access code is ordinary unavailability.
            # All validation failures, including future codes, fail closed as
            # integrity failures without exposing loader detail or partial rows.
            category = (
                "unavailable"
                if str(exc) == "REFERENCE_DATA:RESOURCE_IO"
                else "integrity_failure"
            )
            return cls(failure=category)

    @property
    def available(self) -> bool:
        return self._bundle is not None and self._failure is None

    @property
    def cache_size(self) -> int:
        with self._lock:
            return len(self._cache)

    def status(self) -> dict[str, object]:
        if not self.available:
            category = self._failure or "unavailable"
            return {
                "schema": "reference-library-status-v1",
                "available": False,
                "status": category,
                "error": (
                    "reference bundle integrity failure"
                    if category == "integrity_failure"
                    else "reference bundle unavailable"
                ),
                "network_access_performed": False,
                "persistence_status": "not_attempted",
                "action_status": "not_attempted",
            }
        bundle = self._bundle
        assert bundle is not None
        return {
            "schema": "reference-library-status-v1",
            "available": True,
            "status": "ready",
            "bundle_id": bundle.bundle_id,
            "bundle_version": REFERENCE_BUNDLE_VERSION,
            "manifest_sha256": bundle.manifest_sha256,
            "service_records": len(bundle.services),
            "protocol_records": len(bundle.protocols),
            "cache_entries": self.cache_size,
            "cache_limit": MAX_REFERENCE_CACHE_ENTRIES,
            "sources": self._sources(bundle),
            "warning": bundle.warning,
            "network_access_performed": False,
            "persistence_status": "not_attempted",
            "action_status": "not_attempted",
        }

    def lookup_port(self, transport: str, port: int) -> dict[str, object]:
        # Type checks precede set membership: lists/dicts must fail with the
        # same bounded diagnostic instead of escaping as an unhashable TypeError.
        if (
            type(transport) is not str
            or transport not in {"tcp", "udp", "sctp", "dccp"}
            or type(port) is not int
            or not 0 <= port <= 65_535
        ):
            raise ReferenceLookupError("invalid reference lookup")
        key = ("port", transport, port)
        with self._lock:
            cached = self._cache.get(key)
            if cached is not None:
                self._cache.move_to_end(key)
        if cached is not None:
            return json.loads(cached)
        if not self.available:
            return self.status()
        bundle = self._bundle
        assert bundle is not None
        all_matches = [
            item for item in bundle.services
            if item.transport == transport and item.port_start <= port <= item.port_end
        ]
        result = self._result(
            "port", all_matches, bundle,
            query={"transport": transport, "port": port},
            source_ids=("iana-service-names-port-numbers",),
        )
        self._remember(key, result)
        return json.loads(result)

    def lookup_protocol(self, number: int) -> dict[str, object]:
        if type(number) is not int or not 0 <= number <= 255:
            raise ReferenceLookupError("invalid reference lookup")
        key = ("protocol", "", number)
        with self._lock:
            cached = self._cache.get(key)
            if cached is not None:
                self._cache.move_to_end(key)
        if cached is not None:
            return json.loads(cached)
        if not self.available:
            return self.status()
        bundle = self._bundle
        assert bundle is not None
        all_matches = [
            item for item in bundle.protocols
            if item.decimal_start <= number <= item.decimal_end
        ]
        result = self._result(
            "protocol", all_matches, bundle,
            query={"number": number}, source_ids=("iana-protocol-numbers",),
        )
        self._remember(key, result)
        return json.loads(result)

    def _remember(self, key: tuple[str, str, int], value: bytes) -> None:
        with self._lock:
            self._cache[key] = value
            self._cache.move_to_end(key)
            while len(self._cache) > MAX_REFERENCE_CACHE_ENTRIES:
                self._cache.popitem(last=False)

    @staticmethod
    def _sources(bundle: Any) -> list[dict[str, str]]:
        return [dict(item) for item in getattr(bundle, "source_provenance", ())]

    def _result(
        self, kind: str, all_matches: list[Any], bundle: Any, *,
        query: dict[str, object], source_ids: tuple[str, ...],
    ) -> bytes:
        # Keep only the bounded immutable encoding. Decode a private copy outside the lock.
        matches = all_matches[:MAX_REFERENCE_MATCHES]
        status = (
            "no_match" if not all_matches
            else "one_match" if len(all_matches) == 1
            else "multiple_matches"
        )
        sources = [
            source for source in self._sources(bundle)
            if source.get("id") in source_ids
        ]
        result = {
            "schema": "reference-library-lookup-v1", "status": status,
            "available": True, "kind": kind, "bundle_id": bundle.bundle_id,
            "bundle_version": REFERENCE_BUNDLE_VERSION,
            "manifest_sha256": bundle.manifest_sha256, "query": query,
            "match_count": len(all_matches),
            "matches": [item.public() for item in matches],
            "truncated": len(all_matches) > len(matches), "sources": sources,
            "warning": bundle.warning or REFERENCE_WARNING,
            "network_access_performed": False, "persistence_status": "not_attempted",
            "action_status": "not_attempted",
        }
        encoded = json.dumps(result, sort_keys=True, separators=(",", ":")).encode()
        if len(encoded) > MAX_REFERENCE_RESPONSE_BYTES:
            raise ReferenceLookupError("reference response exceeded bound")
        return encoded


_default_reference_library: ReferenceLibrary | None = None
_default_reference_lock = Lock()


def default_reference_library() -> ReferenceLibrary:
    global _default_reference_library
    with _default_reference_lock:
        if _default_reference_library is None:
            _default_reference_library = ReferenceLibrary.load()
        return _default_reference_library


def _canonical_decimal(value: object, maximum: int) -> bool:
    if not isinstance(value, str) or not value or not value.isascii() or not value.isdecimal():
        return False
    if len(value) > len(str(maximum)) or value != str(int(value)):
        return False
    return 0 <= int(value) <= maximum


def _bounded_query(query: str, *, max_fields: int) -> dict[str, list[str]]:
    """Bound parsing before allocation/conversion; errors never reflect input."""
    if len(query) > MAX_DASHBOARD_QUERY_LENGTH:
        raise ValueError("query is too long")
    try:
        return parse_qs(
            query, keep_blank_values=True, strict_parsing=True,
            encoding="utf-8", errors="strict", max_num_fields=max_fields,
        )
    except (ValueError, UnicodeError):
        raise ValueError("invalid query parameters") from None


def _admit_dashboard_request(handler: DashboardHandler) -> bool:
    try:
        execution_boundary.require_effects_allowed()
    except execution_boundary.Stage0Denied:
        handler._send_json({"state": "denied", "error_code": execution_boundary.DENIAL}, status=403)
        return False
    return True


class _GenericScript:
    """Bare handlers share this fallback. serve() overrides it with per-launch bytes."""

    @cached_property
    def data(self) -> bytes:
        return DASHBOARD_JS.encode()

    def __get__(self, instance, owner) -> bytes:
        return self.data


class DashboardHandler(BaseHTTPRequestHandler):
    http_read_password: str | None = None
    http_password_verifier: PasswordVerifier | None = None
    http_session_token: str | None = None
    login_lock = Lock()
    login_failures = 0
    login_blocked_until = 0.0
    store: DashboardReader
    offline_summary: dict[str, Any] | None = None
    advisory_receipt: dict[str, object] | None = None
    reference_library: ReferenceLibrary | None = None
    suricata_evidence: bytes | None = None
    refresh_seconds: int = 5
    event_limit: int = 50
    setup_evidence: bytes | None = None
    local_checks: LocalChecks | None = None
    macos_checks = None

    @staticmethod
    def macos_fixes():
        from .macos_fixes import report
        return report()

    heartbeat: Heartbeat | None = None
    installer: Installer | None = None
    tool_management_enabled: bool = False
    install_operator_token: str | None = None
    support_app_launcher: SupportAppLauncher | None = None
    macos_sample_since: datetime | None = None
    sign_in_page: bytes = SIGNIN_HTML.encode()
    stylesheet: bytes = DASHBOARD_CSS.encode()
    javascript = _GenericScript()
    ai_settings: AISettings = AISettings()
    ai_receipt_path: Path | None = None
    ai_operator_token: str | None = None
    ai_blocking: BlockingSettings = BlockingSettings()
    ai_internal_networks: tuple[str, ...] = ()
    offline_locations: OfflineLocations | None = None
    companion_automation: CompanionAutomation | None = None
    host_telemetry: HostTelemetry | None = None
    host_checks: HostChecks | None = None
    ways_in: HostChecks | None = None
    lookups = None
    guardian_screen: GuardianScreen | None = None
    support_startup: SupportApps | None = None
    support_config: SupportConfiguration | None = None
    file_inspection = None
    operations = None
    defense = None
    evidence = None
    network_topology = None
    flow_ingestor = None
    reports = None
    knowledge = None
    incidents = None
    intelligence = None
    findings_review = None
    findings_read_lock = Lock()
    automation_preview_lock = Lock()
    maintenance_lock = Lock()
    context_read_lock = Lock()
    _operator_authenticated = False

    def do_GET(self) -> None:  # noqa: N802
        if not _admit_dashboard_request(self):
            return
        if not self._has_expected_host():
            self._send_json({"error": "invalid request host"}, status=400)
            return
        # A bare empty query is equivalent to no parameters on these exact routes too.
        exact = self.path[:-1] if self.path.endswith("?") else self.path
        if exact == '/healthz':
            self._send_json({'status': 'ready', 'package_sha256': PACKAGE_DIGEST})
            return
        if exact == "/sign-in" and self._sign_in_enabled():
            self._send(200, "text/html; charset=utf-8", self.sign_in_page)
            return
        if exact == "/sign-in":
            self._send(303, "text/plain; charset=utf-8", b"open dashboard",
                       extra_headers={"Location": "/"})
            return
        if exact == "/assets/sign-in.css" and self._sign_in_enabled():
            self._send(200, "text/css; charset=utf-8", SIGNIN_CSS.encode())
            return
        if exact == "/assets/sign-in.js" and self._sign_in_enabled():
            self._send(200, "text/javascript; charset=utf-8", SIGNIN_JS.encode())
            return
        if not self._has_operator_http_auth(redirect=exact == "/"):
            return
        try:
            route = urlparse(self.path)
        except ValueError:
            self._send_json({"error": "invalid request target"}, status=400)
            return
        if route.scheme or route.netloc or route.params or route.fragment:
            self._send_json({"error": "invalid request target"}, status=400)
            return
        if route.path == "/":
            page = INDEX_HTML
            if self.macos_sample_since is not None:
                from .dashboard_macos_sample import sample_html
                page = sample_html(self.store, self.macos_sample_since)
            self._send(200, "text/html; charset=utf-8", page.encode())
            return
        if route.path == '/address-map' and not route.query:
            from .dashboard_address_map import MAP_PAGE
            self._send(200, 'text/html; charset=utf-8', MAP_PAGE, map_document=True)
            return
        if route.path == '/incident-map' and not route.query:
            from .dashboard_incident_atlas import MAP_PAGE as INCIDENT_MAP_PAGE
            self._send(200, 'text/html; charset=utf-8', INCIDENT_MAP_PAGE, map_document=True)
            return
        if route.path.startswith('/assets/address-map/') and not route.query:
            from .dashboard_address_map import asset
            try:
                content_type, payload = asset(route.path.removeprefix('/assets/address-map/'))
                self._send(200, content_type, payload)
            except ValueError:
                self._send_json({'error':'unknown map asset'}, status=404)
            return
        if exact == "/assets/black-marble-2016.jpg":
            from .dashboard_horizon import night_map
            data = night_map()
            if data:
                self._send(200, "image/jpeg", data)
            else:
                self._send_json({"error": "map unavailable"}, status=404)
            return
        if route.path == "/assets/dashboard.css":
            self._send(200, "text/css; charset=utf-8", self.stylesheet)
            return
        if route.path == "/assets/dashboard.js":
            self._send(200, "text/javascript; charset=utf-8", self.javascript)
            return
        if route.path == '/assets/report.css':
            from .reporting import REPORT_CSS
            self._send(200, 'text/css; charset=utf-8', REPORT_CSS.encode())
            return
        if route.path == '/api/reports' or route.path.startswith('/api/reports/'):
            self._reports_read(route)
            return
        if route.path == '/api/findings':
            self._findings_read(route)
            return
        if route.path in {'/api/knowledge','/api/knowledge/search','/api/intelligence','/api/intelligence/context','/api/incidents'}:
            from .intelligence_http import read
            read(self,route)
            return
        if route.path in {'/api/storage','/api/storage/history','/api/network','/api/network/history'}:
            provider=self.network_topology if route.path.startswith('/api/network') else self.evidence
            if self.headers.get_all('X-Megalodon-Check',[])!=['1'] or provider is None or not _tool_management_user():
                self._send_json({'error':'explicit local evidence check required'},status=403)
                return
            try:
                if len(route.query)>1024:raise ValueError('Query too long')
                query=parse_qs(route.query,keep_blank_values=True,strict_parsing=True) if route.query else {}
                allowed={'ip','interface','cursor','limit'} if route.path=='/api/network/history' else {'offset','limit','query','group','view'} if route.path=='/api/network' else {'offset','limit','category','cursor','order'} if route.path.endswith('/history') else set()
                if set(query)-allowed or any(len(v)!=1 for v in query.values()):raise ValueError('Unsupported query')
                values={k:v[0] for k,v in query.items()}
                for key in ('offset','limit'):
                    if key in values:
                        if not re.fullmatch(r'[0-9]{1,6}',values[key]):raise ValueError('Invalid page')
                        values[key]=int(values[key])
                if route.path=='/api/network/history':value=provider.device_history(**values)
                elif route.path=='/api/storage':value=provider.snapshot(include_token=True)
                elif route.path.endswith('/history'):value=provider.history(**values)
                else:value=provider.snapshot(include_token=True,**values)
                self._send_json(value)
            except (ValueError,TypeError,OSError,sqlite3.Error):self._send_json({'error':'evidence view unavailable or invalid query'},status=422)
            return
        if route.path in {
            "/api/config", "/api/setup", "/api/local-checks", "/api/summary",
            "/api/traffic", "/api/hud-snapshot", "/api/offline-summary",
            "/api/advisory-receipt", "/api/suricata", "/api/reference/status",
            "/api/heartbeat", "/api/install", "/api/support-apps", "/api/support-start", "/api/companions",
        } and route.query:
            self._send_json({"error": "unsupported query parameter"}, status=400)
            return
        if route.path in {"/api/operations", "/api/defense"}:
            provider = self.operations if route.path == "/api/operations" else self.defense
            if route.query:
                self._send_json({"error": "unsupported query parameter"}, status=400)
            elif self.headers.get_all("X-Megalodon-Check", []) != ["1"] or provider is None or not _tool_management_user():
                self._send_json({"error": "explicit local operations check required"}, status=403)
            else:
                try:
                    value = provider.snapshot() if route.path == "/api/operations" else provider.snapshot(include_token=True)
                    self._send_json(value)
                except (OSError, ValueError):
                    self._send_json({"error": "local operations unavailable"}, status=503)
            return
        if route.path in {'/api/address-investigation','/api/address-map'}:
            if self.headers.get_all('X-Megalodon-Check', []) != ['1'] or self.operations is None or not _tool_management_user():
                self._send_json({'error': 'explicit local investigation check required'}, status=403)
                return
            try:
                from ipaddress import ip_address
                query = _bounded_query(route.query, max_fields=1)
                if set(query) != {'ip'} or len(query['ip']) != 1:
                    raise ValueError('Invalid address query')
                address = query['ip'][0]
                if len(address) > 45 or '%' in address or str(ip_address(address)) != address:
                    raise ValueError('Invalid address')
                map_context = route.path == '/api/address-map'
                value = self.operations.address_location(address) if map_context else self.operations.investigate(address)
                if value is None:
                    self._send_json({'error': 'address is outside the retained endpoint window'}, status=404)
                elif len(json.dumps(value, ensure_ascii=True).encode()) > (8192 if map_context else 16384):
                    self._send_json({'error': 'address investigation unavailable'}, status=503)
                else:
                    self._send_json(value)
            except ValueError:
                self._send_json({'error': 'invalid address investigation query'}, status=422)
            except OSError:
                self._send_json({'error': 'address investigation unavailable'}, status=503)
            return
        if route.path == "/api/support-workflows":
            if route.query:
                self._send_json({"error": "unsupported query parameter"}, status=400)
            elif self.headers.get_all("X-Megalodon-Check", []) != ["1"] or self.support_config is None or not _tool_management_user():
                self._send_json({"error": "explicit local workflow check required"}, status=403)
            else:
                from .support_workflows import snapshot
                self._send_json(snapshot(self.support_config, self.companion_automation))
            return
        if route.path == "/api/live-connections":
            if route.query:
                self._send_json({"error": "unsupported query parameter"}, status=400)
            elif self.headers.get_all("X-Megalodon-Check", []) != ["1"]:
                self._send_json({"error": "explicit local check required"}, status=403)
            elif self.support_config is None or not _tool_management_user():
                self._send_json({"error": "live connections require a local Linux HUD"}, status=403)
            else:
                self._send_json(self.support_config.live_snapshot())
            return
        if route.path == "/api/install/token":
            if (route.query or self.headers.get_all('X-Megalodon-Check', []) != ['1']
                    or self.headers.get_all('Origin', []) not in ([], [f"http://{self.headers.get('Host')}"])
                    or self.support_config is None or not _tool_management_user()):
                self._send_json({'error':'explicit local tool-session check required'},status=403)
            else:
                enabled = self.tool_management_enabled is True and self.install_operator_token is not None
                self._send_json(dict(schema='megalodon-tool-session-v1',enabled=enabled,
                                     token=self.install_operator_token if enabled else None))
            return
        if route.path == '/api/file-inspection':
            if not self._file_inspection_context():
                return
            if route.query or self.headers.get_all('X-Megalodon-Check', []) != ['1']:
                self._send_json({'error': 'explicit local file inspection check required'}, status=403)
            else:
                value = self.file_inspection.snapshot()
                value['token'] = self.support_config.token
                self._send_json(value)
            return
        if route.path == "/api/support-config":
            if route.query:
                self._send_json({"error": "unsupported query parameter"}, status=400)
            elif self.headers.get_all("X-Megalodon-Check", []) != ["1"]:
                self._send_json({"error": "explicit local check required"}, status=403)
            elif self.support_config is None or not _tool_management_user():
                self._send_json({"error": "configuration requires a non-root local Linux HUD"}, status=403)
            else:
                self._send_json(self.support_config.snapshot(include_token=True))
            return
        if route.path == "/api/support-start":
            if route.query:
                self._send_json({"error": "unsupported query parameter"}, status=400)
            elif self.headers.get_all("X-Megalodon-Check", []) != ["1"]:
                self._send_json({"error": "explicit local check required"}, status=403)
            elif self.support_startup is None or not _tool_management_user():
                self._send_json({"error": "support startup requires a non-root local Linux HUD"}, status=403)
            else:
                self._send_json(self.support_startup.snapshot(include_token=True))
            return
        if route.path == "/api/host-telemetry":
            if route.query:
                self._send_json({"error": "unsupported query parameter"}, status=400)
            elif self.headers.get_all("X-Megalodon-Check", []) != ["1"]:
                self._send_json({"error": "explicit local check required"}, status=403)
            elif self.host_telemetry is None:
                self._send_json({"error": "PC counters require local HUD mode"}, status=403)
            else:
                self._send_json(self.host_telemetry.snapshot())
            return
        if route.path == "/api/host-checks":
            if route.query:
                self._send_json({"error": "unsupported query parameter"}, status=400)
            elif self.headers.get_all("X-Megalodon-Check", []) != ["1"]:
                self._send_json({"error": "explicit local check required"}, status=403)
            elif self.host_checks is None:
                self._send_json({"error": "host check results require local HUD mode"}, status=403)
            else:
                self._send_json(self.host_checks.snapshot())
            return
        if route.path == "/api/ways-in":
            if route.query:
                self._send_json({"error": "unsupported query parameter"}, status=400)
            elif self.headers.get_all("X-Megalodon-Check", []) != ["1"]:
                self._send_json({"error": "explicit local check required"}, status=403)
            elif self.ways_in is None:
                self._send_json({"error": "the map requires local HUD mode"}, status=403)
            else:
                self._send_json(self.ways_in.snapshot())
            return
        if route.path == "/api/lookup":
            from .lookup_http import read
            read(self, route.query)
            return
        if route.path in {"/api/defenders", "/api/defenders/practice"}:
            if route.query:
                self._send_json({"error": "unsupported query parameter"}, status=400)
            elif self.headers.get_all("X-Megalodon-Check", []) != ["1"]:
                self._send_json({"error": "explicit local check required"}, status=403)
            elif route.path == "/api/defenders/practice":
                from .defender_practice import run_practice
                self._send_json(run_practice())
            else:
                from .defender_review import snapshot
                desk = self.guardian_screen.desk if self.guardian_screen and _tool_management_user() else None
                self._send_json(snapshot(self.store, desk))
            return
        if route.path == "/api/guardian":
            from .guardian_http import read
            read(self, route.query)
            return
        if route.path == "/api/companions":
            if self.companion_automation is None:
                self._send_json({"schema": "megalodon-companion-automation-v1", "status": {
                    "nmap": "not configured", "clamav": "not configured", "osquery": "not configured"},
                    "results": {}, "advisory": {}})
            else:
                self._send_json(self.companion_automation.snapshot())
            return
        if route.path == "/api/ai/token":
            # The desktop HUD runs as a background service, so the launch
            # terminal is not visible. Hand this launch's AI token to the same
            # local page through the guarded channel Setup already uses for
            # its own (stronger) configuration nonce.
            if route.query:
                self._send_json({"error": "unsupported query parameter"}, status=400)
            elif (self.headers.get_all("X-Megalodon-Check", []) != ["1"] or self.support_config is None
                    or not _tool_management_user() or self.ai_operator_token is None):
                self._send_json({"error": "AI token is available only to the local Setup HUD"}, status=403)
            else:
                self._send_json({"schema": "megalodon-ai-token-v1", "token": self.ai_operator_token})
            return
        if route.path == "/api/ai/status":
            from .ai_provider import status
            if not (self.support_config.settings.ai if self.support_config is not None else self.ai_settings).enabled and not route.query:
                self._send_json(status(self.support_config.settings.ai if self.support_config is not None else self.ai_settings, probe=False))
                return
            token_values = self.headers.get_all("X-Megalodon-AI-Token", [])
            if (route.query or self.headers.get_all("X-Megalodon-AI-Check", []) != ["1"]
                    or self.ai_operator_token is None or len(token_values) != 1
                    or not _token_matches(token_values[0], self.ai_operator_token)):
                self._send_json({"error": "explicit local AI check required"}, status=403)
                return
            from .ai_provider import AIProviderError, operator_request
            try:
                request_id = self._ai_request_id()
            except ValueError:
                self._send_json({'error': 'invalid AI request identity'}, status=400)
                return
            try:
                with operator_request(request_id=request_id):
                    value = status(self.support_config.settings.ai if self.support_config is not None else self.ai_settings, probe=True)
            except AIProviderError as exc:
                self._send_json({'error_code': exc.code}, status=503)
                return
            self._send_json(value)
            return
        if route.path == "/api/setup":
            self._send(200, "application/json; charset=utf-8", self.setup_evidence or setup_snapshot())
            return
        if route.path == "/api/macos-readiness":
            if route.query:
                self._send_json({"error": "unsupported query parameter"}, status=400)
                return
            if (sys.platform != "darwin" or not self._sign_in_enabled()
                    or self.server.server_address[0] not in {"127.0.0.1", "::1"}
                    or self.headers.get_all("X-Megalodon-Check", []) != ["1"]):
                self._send_json({"error": "explicit signed-in macOS evaluation check required"}, status=403)
                return
            from .macos_readiness import MacCheckBusy
            if self.macos_checks is None:
                self._send_json({"error": "Mac check unavailable"}, status=403)
                return
            try:
                payload = self.macos_checks.snapshot()
            except MacCheckBusy:
                self._send_json({"error": "Mac check in progress"}, status=429)
                return
            except (OSError, ValueError, TypeError, OverflowError):
                self._send_json({"error": "Mac check unavailable"}, status=503)
                return
            self._send(200, "application/json; charset=utf-8", payload)
            return
        if route.path == "/api/macos-fixes":
            # The same admission as the readiness check: signed in, loopback, and asked for by name.
            if route.query:
                self._send_json({"error": "unsupported query parameter"}, status=400)
                return
            if (sys.platform != "darwin" or not self._sign_in_enabled()
                    or self.server.server_address[0] not in {"127.0.0.1", "::1"}
                    or self.headers.get_all("X-Megalodon-Check", []) != ["1"]):
                self._send_json({"error": "explicit signed-in macOS evaluation check required"}, status=403)
                return
            from . import macos_fixes
            try:
                payload = json.dumps(self.macos_fixes(), sort_keys=True, separators=(",", ":")).encode()
                if len(payload) > macos_fixes.MAX_BYTES:
                    raise ValueError("Mac fix check response exceeds limit")
            except (OSError, ValueError, TypeError, OverflowError):
                self._send_json({"error": "Mac fix check unavailable"}, status=503)
                return
            self._send(200, "application/json; charset=utf-8", payload)
            return
        if route.path == "/api/local-checks":
            # An explicit same-origin fetch can set this header; cross-origin
            # browser requests need a CORS preflight, which we do not permit.
            if self.headers.get_all("X-Megalodon-Check", []) != ["1"]:
                self._send_json({"error": "explicit local check required"}, status=403)
                return
            if self.local_checks is None:
                self._send_json({"error": "local checks require HUD mode"}, status=403)
                return
            try:
                payload = self.local_checks.snapshot()
            except LocalCheckBusy:
                self._send_json({"error": "local check in progress"}, status=429,
                                extra_headers={"Retry-After": str(CHECK_CACHE_SECONDS)})
                return
            except (OSError, ValueError, TypeError, OverflowError):
                self._send_json({"error": "local checks unavailable"}, status=503)
                return
            self._send(200, "application/json; charset=utf-8", payload)
            return
        if route.path in {"/api/heartbeat", "/api/install", "/api/support-apps"}:
            if self.headers.get_all("X-Megalodon-Check", []) != ["1"]:
                self._send_json({"error": "explicit local check required"}, status=403)
                return
            if self.heartbeat is None:
                self._send_json({"error": "heartbeat requires HUD mode"}, status=403)
                return
            if route.path == "/api/install":
                if self.installer is None:
                    self._send_json({"error": "tool management unavailable"}, status=403)
                    return
                enabled = (self.tool_management_enabled is True
                           and self.install_operator_token is not None and _tool_management_user())
                self._send_json({**install_catalog(), "job": self.installer.status(),
                                 "management": {"enabled": enabled,
                                                "authorization": "per_launch_token" if enabled else "disabled"}})
                return
            if route.path == "/api/support-apps":
                if self.support_app_launcher is None:
                    self._send_json({"error": "support-app actions require HUD mode"}, status=403)
                    return
                self._send_json(self.support_app_launcher.catalog())
                return
            try:
                refresh_headers = self.headers.get_all("X-Megalodon-Refresh", [])
                if refresh_headers and refresh_headers != ["1"]:
                    self._send_json({"error": "invalid refresh request"}, status=400)
                    return
                payload = self.heartbeat.snapshot(force=True) if refresh_headers else self.heartbeat.snapshot()
            except HeartbeatBusy:
                self._send_json({"error": "heartbeat in progress"}, status=429,
                                extra_headers={"Retry-After": str(HEARTBEAT_CACHE_SECONDS)})
                return
            except (OSError, ValueError, TypeError, OverflowError):
                self._send_json({"error": "heartbeat unavailable"}, status=503)
                return
            self._send(200, "application/json; charset=utf-8", payload)
            return
        if route.path == "/api/traffic":
            from .dashboard_traffic import MAX_BYTES, unavailable
            try:
                reader = getattr(self.store, "traffic", None)
                if reader is None:
                    raise StorageSchemaError("DASHBOARD_STORE:NO_DATABASE")
                payload = json.dumps(reader(), separators=(",", ":"), allow_nan=False).encode()
                if len(payload) > MAX_BYTES:
                    raise ValueError("response bound")
            except (StorageSchemaError, ValueError, TypeError, OverflowError):
                self._send_json(unavailable(), status=503)
                return
            self._send(200, "application/json; charset=utf-8", payload)
            return
        if route.path == "/api/hud-snapshot":
            from .hud_snapshot import snapshot_from_projection
            try:
                reader = getattr(self.store, "traffic", None)
                if reader is None:
                    raise ValueError("No database")
                payload = json.dumps(snapshot_from_projection(reader()), separators=(",", ":"), allow_nan=False).encode()
                if len(payload) > 16384:
                    raise ValueError("response bound")
            except (StorageSchemaError, ValueError, TypeError, OverflowError):
                self._send_json({"error": "HUD summary unavailable"}, status=503)
                return
            self._send(200, "application/json; charset=utf-8", payload)
            return
        if route.path == '/api/traffic-history-v2':
            if self.headers.get_all('X-Megalodon-Check') != ['1']:
                self._send_json({'error':'Local check header required'},status=403)
                return
            try:
                params = _bounded_query(route.query, max_fields=3)
                if set(params)-{'start','end','cursor'} or not {'start','end'}<=set(params) or any(len(v)!=1 for v in params.values()):
                    raise ValueError('Invalid history query')
                if self.evidence is None:
                    self._send_json({'error':'Managed history is unavailable'},status=503)
                    return
                from .retained_history import RetainedEvidenceReader
                payload=RetainedEvidenceReader(self.evidence).history_page(**{k:v[0] for k,v in params.items()})
                if len(json.dumps(payload).encode())>256*1024:raise ValueError('History response bound')
                self._send_json(payload)
            except (ValueError,OSError,sqlite3.Error):
                self._send_json({'error':'History is unavailable or its query is invalid'},status=422)
            return
        if route.path == "/api/traffic-history":
            from .dashboard_traffic import MAX_BYTES, history_parameters
            try:
                params = _bounded_query(route.query, max_fields=3)
                if not {"start", "end"} <= set(params) or set(params) - {"start", "end", "before"} or any(len(v) != 1 for v in params.values()):
                    raise ValueError("invalid history query")
                values = {key: items[0] for key, items in params.items()}
                history_parameters(**values)
            except ValueError:
                self._send_json({"error": "history requires a UTC start/end range of at most 31 days and an optional positive before cursor"}, status=400)
                return
            try:
                reader = getattr(self.store, "traffic_history", None)
                if reader is None:
                    raise StorageSchemaError("DASHBOARD_STORE:NO_DATABASE")
                payload = json.dumps(reader(**values), separators=(",", ":"), allow_nan=False).encode()
                if len(payload) > MAX_BYTES:
                    raise ValueError("response bound")
            except (StorageSchemaError, ValueError, TypeError, OverflowError):
                self._send_json({"error": "history unavailable"}, status=503)
                return
            self._send(200, "application/json; charset=utf-8", payload)
            return
        if route.path == "/api/config":
            self._send_json({
                "schema": "dashboard-config-v1", "read_only": True,
                "refresh_seconds": self.refresh_seconds, "event_limit": self.event_limit,
                "offline_summary_available": self.offline_summary is not None,
            })
            return
        if route.path == "/api/summary":
            try:
                summary = self.store.summary()
            except StorageSchemaError:
                self._send_json({"error": "telemetry unavailable"}, status=503)
                return
            self._send_json(summary)
            return
        if route.path == "/api/events":
            try:
                params = _bounded_query(route.query, max_fields=1)
            except ValueError:
                self._send_json({"error": "invalid event query"}, status=400)
                return
            if set(params) - {"limit"}:
                self._send_json({"error": "unsupported query parameter"}, status=400)
                return
            values = params.get("limit")
            if values is None:
                limit = self.event_limit
            elif len(values) != 1 or not _canonical_decimal(values[0], MAX_EVENT_LIMIT):
                self._send_json({"error": "limit must be one canonical decimal integer between 1 and 200"}, status=400)
                return
            else:
                limit = int(values[0])
            if not 1 <= limit <= MAX_EVENT_LIMIT:
                self._send_json({"error": f"limit must be between 1 and {MAX_EVENT_LIMIT}"}, status=400)
                return
            try:
                events = _dashboard_events(self.store, limit)
            except StorageSchemaError:
                self._send_json({"error": "telemetry unavailable"}, status=503)
                return
            self._send_json(events)
            return
        # /api/ingestion-runs (v1) is kept only for existing external callers;
        # the HUD itself reads the source-qualified v2 route exclusively.
        if route.path in {"/api/ingestion-runs", "/api/ingestion-runs-v2"}:
            qualified = route.path == "/api/ingestion-runs-v2"
            try:
                params = _bounded_query(route.query, max_fields=2 if qualified else 1)
            except ValueError:
                self._send_json({"error": "invalid ingestion run query"}, status=400)
                return
            if set(params) - ({"limit", "source"} if qualified else {"limit"}):
                self._send_json({"error": "unsupported query parameter"}, status=400)
                return
            values = params.get("limit")
            if values is None:
                limit = DEFAULT_INGESTION_RUN_LIMIT
            elif len(values) != 1 or not _canonical_decimal(
                values[0], MAX_INGESTION_RUN_LIMIT
            ):
                self._send_json(
                    {
                        "error": (
                            "limit must be one canonical decimal integer "
                            "between 1 and 25"
                        )
                    },
                    status=400,
                )
                return
            else:
                limit = int(values[0])
            if not 1 <= limit <= MAX_INGESTION_RUN_LIMIT:
                self._send_json(
                    {"error": "limit must be between 1 and 25"}, status=400
                )
                return
            source = "all"
            if qualified and "source" in params:
                selected = params["source"]
                if len(selected) != 1 or selected[0] not in {"all", "sample", "jsonl", "scapy"}:
                    self._send_json({"error": "unsupported ingestion source"}, status=400)
                    return
                source = selected[0]
            try:
                runs = self.store.ingestion_runs(
                    limit, source=None if source == "all" else source
                ) if qualified else self.store.ingestion_runs(limit)
            except StorageSchemaError:
                self._send_json({"error": "telemetry unavailable"}, status=503)
                return
            if not qualified:
                self._send_json({
                    "schema": "dashboard-ingestion-runs-v1",
                    "limit": limit,
                    "runs": runs,
                })
                return
            payload = json.dumps({
                "schema": "dashboard-ingestion-runs-v2",
                "limit": limit,
                "source_filter": source,
                "max_runs": MAX_INGESTION_RUN_LIMIT,
                "max_response_bytes": MAX_INGESTION_RUN_RESPONSE_BYTES,
                "not_recorded": ["adapter_identity", "accepted_count", "rejected_count"],
                "runs": runs,
            }, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
            if len(payload) > MAX_INGESTION_RUN_RESPONSE_BYTES:
                self._send_json({"error": "ingestion receipts unavailable"}, status=503)
                return
            self._send(200, "application/json; charset=utf-8", payload)
            return
        if route.path == "/api/offline-summary":
            self._send_json(
                {"available": False} if self.offline_summary is None
                else {"available": True, "snapshot": self.offline_summary}
            )
            return
        if route.path == "/api/suricata":
            # The bytes are owned before binding. Browser input can neither
            # select a path nor cause another store read or snapshot refresh.
            self._send(
                200, "application/json; charset=utf-8",
                self.suricata_evidence if self.suricata_evidence is not None
                else suricata_snapshot(None),
            )
            return
        if route.path == "/api/advisory-receipt":
            self._send_json(
                {
                    "schema": "dashboard-advisory-receipt-v1",
                    "available": False,
                }
                if self.advisory_receipt is None
                else {
                    "schema": "dashboard-advisory-receipt-v1",
                    "available": True,
                    "receipt": self.advisory_receipt,
                }
            )
            return
        if route.path == "/api/integrations":
            try:
                params = _bounded_query(route.query, max_fields=1)
            except ValueError:
                self._send_json({"error": "invalid integration query"}, status=400)
                return
            if set(params) - {"platform"} or any(len(values) != 1 for values in params.values()):
                self._send_json({"error": "unsupported or repeated integration query parameter"}, status=400)
                return
            platform = params.get("platform", [None])[0]
            if platform is not None and platform not in {"linux", "windows", "other"}:
                self._send_json({"error": "unsupported integration platform"}, status=400)
                return
            # Closed built-in catalog only. This route never reads telemetry,
            # probes a binary, launches a process, or contacts another service.
            try:
                payload = integration_plan(platform)
                workflows = payload["workflows"]
                if not isinstance(workflows, list) or len(workflows) != MAX_INTEGRATION_WORKFLOWS:
                    raise ValueError("integration count exceeded bound")
                for item in workflows:
                    for field, value in item.items():
                        if field == "entry_point" and value is None:
                            continue
                        if not isinstance(value, str) or not 1 <= len(value) <= MAX_INTEGRATION_FIELD_LENGTH:
                            raise ValueError("integration field exceeded bound")
                encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
                if len(encoded) > MAX_INTEGRATION_RESPONSE_BYTES:
                    raise ValueError("integration response exceeded bound")
            except (KeyError, TypeError, ValueError, AttributeError):
                self._send_json({"error": "integration map unavailable"}, status=503)
                return
            self._send(200, "application/json; charset=utf-8", encoded)
            return
        if route.path == "/api/reference/status":
            payload = self._reference_library().status()
            self._send_json(payload, status=200 if payload.get("available") else 503)
            return
        if route.path == "/api/reference/port":
            values = self._reference_query(route.query, {"transport", "port"})
            if values is None:
                return
            transport, port_text = values["transport"], values["port"]
            if transport not in {"tcp", "udp", "sctp", "dccp"} or not _canonical_decimal(port_text, 65_535):
                self._send_json({"error": "reference lookup requires one normalized transport and decimal port"}, status=400)
                return
            try:
                payload = self._reference_library().lookup_port(transport, int(port_text))
            except ReferenceLookupError:
                self._send_json({"error": "reference response unavailable"}, status=503)
                return
            self._send_reference_result(payload)
            return
        if route.path == "/api/reference/protocol":
            values = self._reference_query(route.query, {"number"})
            if values is None:
                return
            number_text = values["number"]
            if not _canonical_decimal(number_text, 255):
                self._send_json({"error": "reference lookup requires one decimal protocol number"}, status=400)
                return
            try:
                payload = self._reference_library().lookup_protocol(int(number_text))
            except ReferenceLookupError:
                self._send_json({"error": "reference response unavailable"}, status=503)
                return
            self._send_reference_result(payload)
            return
        self._send(404, "text/plain; charset=utf-8", b"not found")

    def do_POST(self) -> None:  # noqa: N802
        if not _admit_dashboard_request(self):
            return
        if self.macos_sample_since is not None and self.path != "/sign-in":
            if not self._has_expected_host():
                self._send_json({"error": "invalid request host"}, status=400)
            elif self._has_operator_http_auth():
                self._send_json({"error": "read-only Mac sample"}, status=403)
            return
        # Validate the support action before choosing its lock policy. Cancellation
        # must be reachable while a synchronous compatibility AI request owns it.
        # A guardian answer has its own file locks, and turning requests off must
        # not wait for whatever else this HUD is doing.
        # Sign-in changes only login state, which its own login lock serializes,
        # so a long local operation must not turn a correct password into a 409.
        if (self.path in {'/api/support-config', '/api/ai/cancel', '/api/file-inspection/run', '/api/file-inspection/cancel',
                          '/api/guardian'}
                or (self.path == '/sign-in' and self._sign_in_enabled())):
            self._dispatch_POST()
            return
        if self.path in {'/api/storage', '/api/network'}:
            if not self._has_expected_host():
                self._send_json({"error": "invalid request host"}, status=400)
                return
            if not self._has_operator_http_auth() or not self._evidence_action_envelope():
                return
            # Dispatch must not rerun the password check: that would hold the
            # shared one-check-at-a-time admission twice for one request.
            self._operator_authenticated = True
        # Expected-Host validation comes before routing or store access, so a
        # busy HUD must not answer a foreign Host with "in progress".
        if not self._has_expected_host():
            self._send_json({"error": "invalid request host"}, status=400)
            return
        if not self.maintenance_lock.acquire(blocking=False):
            self._take_waiting_body()
            self._send_json({'error':'A local operation is in progress; retry shortly.'},status=409)
            return
        # Hold the response until the lock is released, so a client that sends
        # its next request as soon as it reads this one never finds it held.
        connection_writer, self.wfile = self.wfile, io.BytesIO()
        try:self._dispatch_POST()
        finally:
            self.maintenance_lock.release()
            response, self.wfile = self.wfile.getvalue(), connection_writer
            if response:self.wfile.write(response)

    def _dispatch_POST(self) -> None:
        if not _admit_dashboard_request(self):
            return
        if not self._has_expected_host():
            self._send_json({"error": "invalid request host"}, status=400)
            return
        if self.path == "/sign-in" and self._sign_in_enabled():
            self._sign_in()
            return
        if not self._operator_authenticated and not self._has_operator_http_auth():
            return
        if self.path in {'/api/reports/create', '/api/reports/cancel', '/api/reports/schedule'}:
            self._reports_action()
            return
        if self.path in {'/api/knowledge','/api/intelligence','/api/incidents'}:
            from .intelligence_http import action
            action(self)
            return
        if self.path == '/api/findings':
            self._findings_action()
            return
        if self.path == '/api/guardian':
            from .guardian_http import action
            action(self)
            return
        if self.path == "/api/ai/ask":
            self._ai_ask()
            return
        if self.path == "/api/ai/cancel":
            self._ai_cancel()
            return
        if self.path == "/api/defense":
            self._defense_action()
            return
        if self.path in {'/api/storage','/api/network'}:
            self._evidence_action()
            return
        if self.path == "/api/install":
            self._install()
            return
        if self.path == "/api/support-start":
            self._support_apps_start()
            return
        if self.path == "/api/support-config":
            self._support_config_action()
            return
        if self.path in {'/api/file-inspection/run', '/api/file-inspection/cancel'}:
            self.close_connection = True
            if not self._file_inspection_context():
                return
            from .file_inspection_http import action
            action(self)
            return
        if self.path == "/api/support-apps":
            self._open_support_app()
            return
        if self.path == "/api/offline-locations":
            self._offline_locations()
            return
        if self.path == "/api/automation-preview":
            self._automation_preview()
            return
        self._send_json({"error": "method not allowed"}, status=405, extra_headers={"Allow": "GET"})

    def _reports_read(self, route):
        provider = self.reports
        if (provider is None or not _tool_management_user()
                or self.headers.get_all('X-Megalodon-Check', []) != ['1']):
            self._send_json({'error': 'explicit local report check required'}, status=403)
            return
        try:
            if route.path == '/api/reports' and not route.query:
                self._send_json(provider.snapshot())
                return
            match = re.fullmatch(r'/api/reports/([a-f0-9]{32})/(html|json|csv|findings)', route.path)
            if not match or len(route.query) > 256:
                raise ValueError('Invalid report identity')
            identifier, kind = match.groups()
            if kind == 'findings':
                query = parse_qs(route.query, keep_blank_values=True, strict_parsing=True) if route.query else {}
                if set(query)-{'offset','limit'} or any(len(v)!=1 or not re.fullmatch(r'[0-9]{1,5}',v[0]) for v in query.values()):
                    raise ValueError('Invalid finding page')
                self._send_json(provider.findings(identifier, **{k:int(v[0]) for k,v in query.items()}))
            else:
                if route.query:
                    raise ValueError('Unsupported download query')
                content_type, raw = provider.download(identifier, kind)
                self._send(200, content_type, raw, extra_headers={
                    'Content-Disposition': f'attachment; filename="megalodon-report-{identifier}.{kind}"'})
        except (ValueError, OSError, sqlite3.Error):
            self._send_json({'error': 'Saved report is unavailable, expired or incomplete. Make a new report.'}, status=422)

    def _reports_action(self):
        provider = self.reports
        tokens = self.headers.get_all('X-Megalodon-Reports-Token', [])
        if (provider is None or not _tool_management_user() or len(tokens)!=1 or len(tokens[0])!=32
                or not tokens[0].isascii() or not hmac.compare_digest(tokens[0],provider.token)
                or self.headers.get_all('Origin',[])!=[f'http://{self.headers.get("Host")}']
                or self.headers.get_all('Content-Type',[])!=['application/json']
                or self.headers.get_all('Transfer-Encoding',[]) or self.headers.get_all('Content-Encoding',[])):
            self._send_json({'error':'same-origin local report action required'},status=403)
            return
        lengths=self.headers.get_all('Content-Length',[])
        if len(lengths)!=1 or not re.fullmatch(r'[0-9]{1,4}',lengths[0]) or not 2<=int(lengths[0])<=8192:
            self._send_json({'error':'invalid request length'},status=400)
            return
        try:
            from .ai_provider import _strict_pairs
            self.connection.settimeout(2)
            raw=self.rfile.read(int(lengths[0]))
            if len(raw)!=int(lengths[0]):raise ValueError('Incomplete body')
            body=json.loads(raw.decode(),object_pairs_hook=_strict_pairs,
                parse_constant=lambda _: (_ for _ in ()).throw(ValueError('Non-finite JSON is invalid')))
            if type(body) is not dict:raise ValueError('Expected object')
            if self.path.endswith('/create'):value=provider.create(body)
            elif self.path.endswith('/schedule'):value=provider.configure(body)
            elif body=={}:value=provider.cancel()
            else:raise ValueError('Invalid cancellation')
            self._send_json(value)
        except (ValueError,OSError,sqlite3.Error,RecursionError):
            self._send_json({'error':'Report request could not be applied. Check the dates, current job and managed storage.'},status=422)

    def _evidence_action_envelope(self) -> bool:
        network=self.path=='/api/network'
        provider=self.network_topology if network else self.evidence
        header='X-Megalodon-Network-Token' if network else 'X-Megalodon-Storage-Token'
        tokens=self.headers.get_all(header,[])
        if (provider is None or not _tool_management_user() or len(tokens)!=1 or len(tokens[0])!=32 or not tokens[0].isascii()
                or not hmac.compare_digest(tokens[0],provider.token)
                or self.headers.get_all('Origin',[])!=[f'http://{self.headers.get("Host")}']
                or self.headers.get_all('Content-Type',[])!=['application/json']
                or self.headers.get_all('Transfer-Encoding',[]) or self.headers.get_all('Content-Encoding',[])):
            self._send_json({'error':'same-origin local configuration required'},status=403)
            return False
        lengths=self.headers.get_all('Content-Length',[])
        if len(lengths)!=1 or not re.fullmatch(r'[0-9]{1,4}',lengths[0]) or not 2<=int(lengths[0])<=8192:
            self._send_json({'error':'invalid request length'},status=400)
            return False
        return True

    def _evidence_action(self):
        if not self._evidence_action_envelope():
            return
        network=self.path=='/api/network'
        provider=self.network_topology if network else self.evidence
        lengths=self.headers.get_all('Content-Length',[])
        try:
            from .ai_provider import _strict_pairs
            self.connection.settimeout(2)
            body=json.loads(self.rfile.read(int(lengths[0])).decode(),object_pairs_hook=_strict_pairs,
                parse_constant=lambda _: (_ for _ in ()).throw(ValueError('Non-finite JSON is invalid')))
            if type(body) is not dict:raise ValueError('Expected action object')
            if network:value=provider.configure(body)
            elif set(body)=={'action','policy'} and body['action']=='preview':value=provider.preview(body['policy'])
            elif set(body)=={'action','preview_id'} and body['action']=='apply':
                # Finish existing legacy/managed runs before enrolling old data
                # or changing the recording mode. Never delete an active writer.
                provider.validate_preview(body['preview_id'])
                if self.defense is not None and self.defense.snapshot()['job']['state']=='running':
                    raise ValueError('Wait for the current defense action before changing evidence policy.')
                if self.support_config.snapshot()['job']['state']=='running':
                    raise ValueError('Wait for the current setup action before changing evidence policy.')
                running=self.support_config.background.snapshot()['enabled']
                if self.reports:
                    try:self.reports.close()
                    except ValueError:
                        # A still-running build refuses the apply; the
                        # scheduler it stopped must not stay stopped.
                        self.reports.start()
                        raise
                interface=self.support_config._settings['interface']
                try:
                    self.support_config.background.stop()
                    if self.flow_ingestor:self.flow_ingestor.close()
                    value=provider.apply(body['preview_id'])
                finally:
                    if self.flow_ingestor:self.flow_ingestor.start()
                    if running:self.support_config.background.start(interface)
                    if self.reports:self.reports.start()
            elif set(body)=={'action','ids'} and body['action']=='save_case':value=provider.save_case(body['ids'])
            else:raise ValueError('Unsupported managed evidence action')
            self._send_json(value)
        except (ValueError,OSError,sqlite3.Error,RecursionError):
            self._send_json({'error':'settings could not be applied; refresh the preview and review storage status'},status=422)

    def _findings_read(self, route) -> None:
        provider = self.findings_review
        if (provider is None or not _tool_management_user()
                or self.headers.get_all('X-Megalodon-Check', []) != ['1']):
            self._send_json({'error': 'Explicit local findings check required'}, status=403)
            return
        if not self.findings_read_lock.acquire(blocking=False):
            self._send_json({'error': 'A retained findings read is already running'}, status=409)
            return
        try:
            if len(route.query) > 4096:
                raise ValueError('Query exceeds bounds')
            query = parse_qs(route.query, keep_blank_values=True, strict_parsing=True) if route.query else {}
            if any(len(v) != 1 for v in query.values()):
                raise ValueError('Duplicate findings query')
            value = provider.snapshot(**{k: v[0] for k, v in query.items()})
            payload = json.dumps(value, separators=(',', ':'), allow_nan=False).encode()
            if len(payload) > 262144:
                raise ValueError('Findings response exceeds its bound')
        except (ValueError, OSError, sqlite3.Error, KeyError, TypeError):
            payload = None
        finally:
            self.findings_read_lock.release()
        # Answer after the release, so a client that asks again as soon as it
        # reads this response never finds its own earlier read still running.
        if payload is None:
            self._send_json({'error': 'Retained findings scope changed or is unavailable. Restart the time range.'}, status=422)
        else:
            self._send(200, 'application/json; charset=utf-8', payload)

    def _findings_action(self) -> None:
        from .findings_review import validate_action, FindingsBusy, FindingsReviewBlocked
        provider = self.findings_review
        tokens = self.headers.get_all('X-Megalodon-Findings-Token', [])
        if (provider is None or not _tool_management_user() or len(tokens) != 1
                or len(tokens[0]) != 32 or not tokens[0].isascii()
                or not hmac.compare_digest(tokens[0], provider.token)
                or self.headers.get_all('Origin', []) != [f'http://{self.headers.get("Host")}']
                or self.headers.get_all('Content-Type', []) != ['application/json']
                or self.headers.get_all('Transfer-Encoding', []) or self.headers.get_all('Content-Encoding', [])):
            self._send_json({'error': 'Same-origin local findings action required'}, status=403)
            return
        lengths = self.headers.get_all('Content-Length', [])
        if len(lengths) != 1 or not re.fullmatch(r'[0-9]{1,4}', lengths[0]) or not 2 <= int(lengths[0]) <= 2048:
            self._send_json({'error': 'Invalid findings request length'}, status=400)
            return
        try:
            from .ai_provider import _strict_pairs
            self.connection.settimeout(2)
            raw = self.rfile.read(int(lengths[0]))
            if len(raw) != int(lengths[0]):
                raise ValueError('Incomplete request')
            body = json.loads(raw.decode(), object_pairs_hook=_strict_pairs,
                              parse_constant=lambda _: (_ for _ in ()).throw(ValueError('Non-finite value')))
            validate_action(body)
        except (ValueError, OSError, UnicodeError, TypeError, RecursionError):
            self._send_json({'error': 'Unsupported findings action'}, status=400)
            return
        try:
            value = provider.action(body)
        except FindingsBusy:
            self._send_json({'error': 'A selected-finding review is already running'}, status=409)
            return
        except FindingsReviewBlocked as exc:
            self._send_json({'error': str(exc), 'error_code': exc.code}, status=503)
            return
        except (ValueError, OSError, sqlite3.Error, KeyError, TypeError):
            self._send_json({'error': 'Selected context or impact preview changed. Refresh before acting.'}, status=422)
            return
        self._send_json(value, status=202)

    def _defense_action(self) -> None:
        from .defense import validate_request, DefenseBusy
        tokens = self.headers.get_all("X-Megalodon-Defense-Token", [])
        if (self.defense is None or not _tool_management_user()
                or len(tokens) != 1 or len(tokens[0]) != 32 or not tokens[0].isascii()
                or not hmac.compare_digest(tokens[0], self.defense.token)
                or self.headers.get_all("Origin", []) != [f"http://{self.headers.get('Host')}"]
                or self.headers.get_all("Content-Type", []) != ["application/json"]
                or self.headers.get_all("Transfer-Encoding", []) or self.headers.get_all("Content-Encoding", [])):
            self._send_json({"error": "same-origin local defense action required"}, status=403)
            return
        lengths = self.headers.get_all("Content-Length", [])
        if (len(lengths) != 1 or len(lengths[0]) > 4 or not lengths[0].isascii() or not lengths[0].isdigit()
                or not 2 <= int(lengths[0]) <= 2048):
            self._send_json({"error": "invalid defense request length"}, status=400)
            return
        try:
            from .ai_provider import _strict_pairs
            self.connection.settimeout(2)
            body = json.loads(self.rfile.read(int(lengths[0])).decode("utf-8"),object_pairs_hook=_strict_pairs)
            validate_request(body)
        except (ValueError, OSError, RecursionError):
            self._send_json({"error": "unsupported defense request"}, status=400)
            return
        try:
            value = self.defense.start(body)
        except DefenseBusy:
            self._send_json({"error": "defense action already running"}, status=409)
            return
        except ValueError:
            self._send_json({"error": "defense action unavailable; check audit status"}, status=422)
            return
        self._send_json(value,status=202)

    def _offline_locations(self) -> None:
        # An Origin and custom header are required even for this read-only local
        # projection, so another website cannot query private address metadata.
        expected_origin = f"http://{self.headers.get('Host')}"
        if (self.headers.get_all("Origin", []) != [expected_origin]
                or self.headers.get_all("X-Megalodon-Location", []) != ["1"]
                or self.headers.get_all("Content-Type", []) != ["application/json"]
                or self.headers.get_all("Transfer-Encoding", [])
                or self.headers.get_all("Content-Encoding", [])):
            self._send_json({"error": "same-origin local lookup required"}, status=403)
            return
        lengths = self.headers.get_all("Content-Length", [])
        if (len(lengths) != 1 or len(lengths[0]) > 4 or not lengths[0].isascii() or not lengths[0].isdigit()
                or not 2 <= int(lengths[0]) <= 2048):
            self._send_json({"error": "invalid lookup length"}, status=400)
            return
        try:
            from .ai_provider import _strict_pairs
            self.connection.settimeout(2)
            body = json.loads(self.rfile.read(int(lengths[0])).decode("utf-8"),
                              object_pairs_hook=_strict_pairs)
            if type(body) is not dict or set(body) != {"ips"}:
                raise ValueError("invalid lookup body")
            validate_lookup_ips(body["ips"])
        # OSError covers a body that stops arriving before the 2-second timeout.
        except (ValueError, UnicodeError, TypeError, OverflowError, RecursionError, OSError):
            self._send_json({"error": "invalid offline location request"}, status=400)
            return
        try:
            response = (self.offline_locations.lookup(body["ips"]) if self.offline_locations is not None
                        else unconfigured_locations(body["ips"]))
            payload = json.dumps(response, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
            if len(payload) > 4096:
                raise ValueError("lookup response bound")
        except Exception:
            self._send_json({"error": "offline location lookup unavailable"}, status=503)
            return
        self._send(200, "application/json; charset=utf-8", payload)
    def _automation_preview(self) -> None:
        """Calculate a fixed recurrence; never create or run a job."""
        expected_origin = f"http://{self.headers.get('Host')}"
        if (self.local_checks is None
                or self.headers.get_all("X-Megalodon-Preview", []) != ["1"]
                or self.headers.get_all("Origin", []) != [expected_origin]
                or self.headers.get_all("Content-Type", []) != ["application/json"]
                or self.headers.get_all("Transfer-Encoding", [])
                or self.headers.get_all("Content-Encoding", [])):
            self._send_json({"error": "explicit local preview required"}, status=403)
            return
        lengths = self.headers.get_all("Content-Length", [])
        if (len(lengths) != 1 or len(lengths[0]) > 3 or not lengths[0].isascii()
                or not lengths[0].isdigit() or not 1 <= int(lengths[0]) <= 512):
            self._send_json({"error": "invalid preview request length"}, status=400)
            return
        if not self.automation_preview_lock.acquire(blocking=False):
            self._send_json({"error": "preview already in progress"}, status=429)
            return
        try:
            from .ai_provider import _strict_pairs
            from .automation_schedule import AutomationScheduleError, next_occurrences
            self.connection.settimeout(2)
            body = json.loads(self.rfile.read(int(lengths[0])).decode("utf-8"),
                              object_pairs_hook=_strict_pairs)
            if (type(body) is not dict
                    or set(body) != {"dtstart", "schedule_timezone", "preset"}
                    or type(body["dtstart"]) is not str or len(body["dtstart"]) > 32
                    or type(body["schedule_timezone"]) is not str or len(body["schedule_timezone"]) > 128
                    or type(body["preset"]) is not str or body["preset"] not in ACTION_PRESETS):
                raise ValueError("invalid preview fields")
            occurrences = next_occurrences(
                dtstart=body["dtstart"], schedule_timezone=body["schedule_timezone"],
                rrule=ACTION_PRESETS[body["preset"]], limit=8,
            )
            self._send_json({"schema_version": "megalodon-automation-preview-v1",
                             "status": "preview_only", "occurrences": [dict(item) for item in occurrences]})
        except (AutomationScheduleError, ValueError, OSError, OverflowError) as exc:
            self._send_json({"error_code": getattr(exc, "code", "PREVIEW_UNAVAILABLE")}, status=400)
        finally:
            self.automation_preview_lock.release()

    def _ai_operator_envelope(self) -> bool:
        """Exact per-launch token and same-origin JSON; no encodings or aliases."""
        token_values = self.headers.get_all("X-Megalodon-AI-Token", [])
        return (self.ai_operator_token is not None and len(token_values) == 1
                and _token_matches(token_values[0], self.ai_operator_token)
                and self.headers.get_all("Origin", []) == [f"http://{self.headers.get('Host')}"]
                and self.headers.get_all("Content-Type", []) == ["application/json"]
                and not self.headers.get_all("Transfer-Encoding", [])
                and not self.headers.get_all("Content-Encoding", []))

    def _ai_request_id(self):
        """Optional compatibility header; new HUD operations always bind an ID."""
        values = self.headers.get_all('X-Megalodon-AI-Request', [])
        if not values:
            return None
        if len(values) != 1 or re.fullmatch(r'[a-f0-9]{32}', values[0]) is None:
            raise ValueError('Invalid AI request identity')
        return values[0]

    def _ai_cancel(self) -> None:
        """Stop this HUD's operator model request; reachable while /api/ai/ask runs."""
        if not self._ai_operator_envelope():
            self._send_json({"error": "AI operator authorization required"}, status=403)
            return
        lengths = self.headers.get_all("Content-Length", [])
        if (len(lengths) != 1 or not re.fullmatch(r'[0-9]{1,2}', lengths[0])
                or not 2 <= int(lengths[0]) <= 96):
            self._send_json({"error": "invalid AI request length"}, status=400)
            return
        self.connection.settimeout(2)
        try:
            from .ai_provider import _strict_pairs, cancel_operator
            body = self.rfile.read(int(lengths[0]))
            if len(body) != int(lengths[0]):
                raise ValueError('Incomplete AI cancel request')
            if body == b"{}":
                # Compatibility only: older clients explicitly cancel all HUD
                # operator requests. New browser code never uses this form.
                cancelled = cancel_operator()
                result = {"schema": "megalodon-ai-cancel-v1", "cancelled": cancelled}
            else:
                value = json.loads(body.decode('utf-8'), object_pairs_hook=_strict_pairs)
                if (type(value) is not dict or set(value) != {'request_id'}
                        or type(value['request_id']) is not str
                        or re.fullmatch(r'[a-f0-9]{32}', value['request_id']) is None):
                    raise ValueError('Invalid AI cancel request')
                result = {"schema": "megalodon-ai-cancel-v1", "request_id": value['request_id'],
                          "cancelled": cancel_operator(request_id=value['request_id'])}
        except (OSError, ValueError, UnicodeError):
            self._send_json({"error": "invalid AI cancel request"}, status=400)
            return
        self._send_json(result)

    def _ai_ask(self) -> None:
        if (not (self.support_config.settings.ai if self.support_config is not None else self.ai_settings).enabled
                or not self._ai_operator_envelope()):
            self._send_json({"error": "AI operator authorization required"}, status=403)
            return
        from . import local_model_runtime
        failure = local_model_runtime.binding_failure()
        if failure is not None:
            self._send_json({"schema": "megalodon-ai-answer-v1", "state": "unbound",
                             "error_code": failure, "message": local_model_runtime.MESSAGE}, status=503)
            return
        lengths = self.headers.get_all("Content-Length", [])
        if (len(lengths) != 1 or len(lengths[0]) > 3 or not lengths[0].isascii()
                or not lengths[0].isdigit() or not 1 <= int(lengths[0]) <= 256):
            self._send_json({"error": "invalid AI request length"}, status=400)
            return
        try:
            from .ai_provider import _strict_pairs
            from .ai_broker import Broker, ReceiptStore
            from .ai_interface import QUESTIONS, ask
            self.connection.settimeout(2)
            body = json.loads(self.rfile.read(int(lengths[0])).decode("utf-8"),
                              object_pairs_hook=_strict_pairs)
            if (type(body) is not dict or set(body) != {"question"}
                    or type(body["question"]) is not str or body["question"] not in QUESTIONS):
                raise ValueError("invalid AI question")
            if self.ai_receipt_path is None:
                raise ValueError("AI audit path unavailable")
            from .managed_receipts import ManagedReceipts
            from .ai_provider import operator_request
            with operator_request(request_id=self._ai_request_id()), (ManagedReceipts(self.evidence) if self.evidence is not None and self.evidence.enabled else ReceiptStore(self.ai_receipt_path)) as receipts:
                answer = ask(body["question"], Broker(
                    self.store, receipts, self.support_config.settings.ai if self.support_config is not None else self.ai_settings, self.ai_blocking,
                    knowledge=self.knowledge,intelligence=self.intelligence,
                    internal_networks=self.ai_internal_networks))
            self._send_json(answer)
        except (ValueError, OSError, RuntimeError) as exc:
            self._send_json({"schema": "megalodon-ai-answer-v1", "state": "failed",
                             "error_code": getattr(exc, "code", "AI_UNAVAILABLE")}, status=503)

    def _take_waiting_body(self) -> None:
        """Read a small request body before refusing it: closing with bytes unread resets the connection, and the
        reply can be lost. One bounded read, so a slow client cannot hold the thread."""
        lengths = self.headers.get_all("Content-Length", [])
        if (len(lengths) == 1 and lengths[0].isascii() and lengths[0].isdigit() and len(lengths[0]) <= 4
                and int(lengths[0])):
            try:
                self.connection.settimeout(2)
                self.rfile.read1(int(lengths[0]))
            except OSError:
                pass

    def _support_config_action(self) -> None:
        if not _admit_dashboard_request(self):
            return
        expected_origin = f"http://{self.headers.get('Host')}"
        tokens = self.headers.get_all("X-Megalodon-Config-Token", [])
        if (self.support_config is None or not _tool_management_user()
                or len(tokens) != 1 or len(tokens[0]) != 32 or not tokens[0].isascii()
                or not hmac.compare_digest(tokens[0], self.support_config.token)
                or self.headers.get_all("Origin", []) != [expected_origin]
                or self.headers.get_all("Content-Type", []) != ["application/json"]
                or self.headers.get_all("Transfer-Encoding", [])
                or self.headers.get_all("Content-Encoding", [])):
            self._send_json({"error": "same-origin local configuration action required"}, status=403)
            return
        lengths = self.headers.get_all("Content-Length", [])
        if (len(lengths) != 1 or len(lengths[0]) > 4
                or not lengths[0].isascii() or not lengths[0].isdigit()
                or not 2 <= int(lengths[0]) <= 2048):
            self._send_json({"error": "invalid configuration request length"}, status=400)
            return
        try:
            from .ai_provider import _strict_pairs
            from .support_config import validate_action
            self.connection.settimeout(2)
            body = json.loads(self.rfile.read(int(lengths[0])).decode("utf-8"), object_pairs_hook=_strict_pairs)
            validate_action(body)
        except (ValueError, OSError, RecursionError):
            self._send_json({"error": "unsupported configuration request"}, status=400)
            return
        needs_lock = body['action'] not in {'model_cancel', 'zeek_stop'}
        if needs_lock and not self.maintenance_lock.acquire(blocking=False):
            self._send_json({'error':'A local operation is in progress; retry shortly.'},status=409)
            return
        try:
            response = self.support_config.start(body)
        except ConfigBusy:
            self._send_json({"error": "another support action is running"}, status=409)
            return
        except ValueError:
            self._send_json({"error": "configuration changed or action did not finish; check status"}, status=422)
            return
        finally:
            if needs_lock:
                self.maintenance_lock.release()
        self._send_json(response, status=202)

    def _support_apps_start(self) -> None:
        """One fixed local start plan, protected from cross-site invocation."""
        expected_origin = f"http://{self.headers.get('Host')}"
        tokens = self.headers.get_all("X-Megalodon-Support-Token", [])
        if (self.support_startup is None or not _tool_management_user()
                or len(tokens) != 1 or len(tokens[0]) != 32 or not tokens[0].isascii()
                or not hmac.compare_digest(tokens[0], self.support_startup.token)
                or self.headers.get_all("Origin", []) != [expected_origin]
                or self.headers.get_all("Content-Type", []) != ["application/json"]
                or self.headers.get_all("Transfer-Encoding", [])
                or self.headers.get_all("Content-Encoding", [])):
            self._send_json({"error": "same-origin local support action required"}, status=403)
            return
        lengths = self.headers.get_all("Content-Length", [])
        if (len(lengths) != 1 or len(lengths[0]) > 2
                or not lengths[0].isascii() or not lengths[0].isdigit()
                or not 2 <= int(lengths[0]) <= 64):
            self._send_json({"error": "invalid support request length"}, status=400)
            return
        try:
            from .ai_provider import _strict_pairs
            self.connection.settimeout(2)
            body = json.loads(self.rfile.read(int(lengths[0])).decode("utf-8"),
                              object_pairs_hook=_strict_pairs)
            if type(body) is not dict or body != {"action": "start"}:
                raise ValueError("invalid support action")
        except (ValueError, OSError):
            self._send_json({"error": "only the fixed support start action is allowed"}, status=400)
            return
        try:
            status = self.support_startup.start()
        except SupportBusy:
            self._send_json({"error": "support startup or tool maintenance is already in progress"}, status=409)
            return
        self._send_json(status, status=202)

    def _install(self) -> None:
        # Same-origin custom headers and the enabled launch's session nonce
        # protect explicit local actions. Root package changes still use pkexec.
        expected_origin = f"http://{self.headers.get('Host')}"
        tokens = self.headers.get_all("X-Megalodon-Install-Token", [])
        if (self.installer is None
                or self.tool_management_enabled is not True
                or self.install_operator_token is None
                or not _tool_management_user()
                or len(tokens) != 1 or len(tokens[0]) != 32 or not tokens[0].isascii()
                or not hmac.compare_digest(tokens[0], self.install_operator_token)
                or self.headers.get_all("X-Megalodon-Install", []) != ["1"]
                or self.headers.get_all("Origin", []) != [expected_origin]
                or self.headers.get_all("Content-Type", []) != ["application/json"]
                or self.headers.get_all("Transfer-Encoding", [])
                or self.headers.get_all("Content-Encoding", [])):
            self._send_json({"error": "tool management operator authorization required"}, status=403)
            return
        lengths = self.headers.get_all("Content-Length", [])
        if (len(lengths) != 1 or len(lengths[0]) > 2
                or not lengths[0].isascii() or not lengths[0].isdigit()
                or not 1 <= int(lengths[0]) <= 96):
            self._send_json({"error": "invalid install request length"}, status=400)
            return
        try:
            from .ai_provider import _strict_pairs
            self.connection.settimeout(2)
            body = json.loads(self.rfile.read(int(lengths[0])).decode("utf-8"),
                              object_pairs_hook=_strict_pairs)
        except (ValueError, OSError):
            self._send_json({"error": "invalid install request"}, status=400)
            return
        if (type(body) is not dict or not {"tool"} <= set(body) <= {"tool", "action"}
                or type(body["tool"]) is not str or body["tool"] not in INSTALLABLES
                or type(body.get("action", "install")) is not str
                or body.get("action", "install") not in INSTALL_ACTIONS):
            self._send_json({"error": "unknown tool or action"}, status=400)
            return
        try:
            status = self.installer.start(body["tool"], body.get("action", "install"))
        except InstallBusy:
            self._send_json({"error": "another installation is running"}, status=409)
            return
        except InstallUnavailable:
            self._send_json({"error": "this action is not available for this tool on this computer"}, status=422)
            return
        self._send_json(status, status=202)

    def _open_support_app(self) -> None:
        expected_origin = f"http://{self.headers.get('Host')}"
        tokens = self.headers.get_all("X-Megalodon-Install-Token", [])
        if (self.support_app_launcher is None
                or self.tool_management_enabled is not True
                or self.install_operator_token is None
                or not _tool_management_user()
                or len(tokens) != 1 or len(tokens[0]) != 32 or not tokens[0].isascii()
                or not hmac.compare_digest(tokens[0], self.install_operator_token)
                or self.headers.get_all("X-Megalodon-Support-App", []) != ["1"]
                or self.headers.get_all("Origin", []) != [expected_origin]
                or self.headers.get_all("Content-Type", []) != ["application/json"]
                or self.headers.get_all("Transfer-Encoding", [])
                or self.headers.get_all("Content-Encoding", [])):
            self._send_json({"error": "support-app operator authorization required"}, status=403)
            return
        lengths = self.headers.get_all("Content-Length", [])
        if (len(lengths) != 1 or len(lengths[0]) > 2
                or not lengths[0].isascii() or not lengths[0].isdigit()
                or not 7 <= int(lengths[0]) <= 64):
            self._send_json({"error": "invalid support-app request length"}, status=400)
            return
        try:
            from .ai_provider import _strict_pairs
            self.connection.settimeout(2)
            body = json.loads(self.rfile.read(int(lengths[0])).decode("utf-8"),
                              object_pairs_hook=_strict_pairs)
        except (ValueError, OSError):
            self._send_json({"error": "invalid support-app request"}, status=400)
            return
        if (type(body) is not dict or set(body) != {"app"}
                or type(body["app"]) is not str):
            self._send_json({"error": "unknown support app"}, status=400)
            return
        try:
            result = self.support_app_launcher.launch(body["app"])
        except SupportAppBusy:
            self._send_json({"error": "wait before opening this app again"}, status=429,
                            extra_headers={"Retry-After": "1"})
            return
        except SupportAppUnavailable:
            self._send_json({"error": "this app is unavailable in the current desktop session"}, status=422)
            return
        except SupportAppLaunchFailed:
            self._send_json({"error": "the app could not be opened"}, status=503)
            return
        self._send_json(result, status=202)

    def _reference_library(self) -> ReferenceLibrary:
        library = self.reference_library
        if library is None:
            library = default_reference_library()
        return library

    def _reference_query(self, query: str, expected: set[str]) -> dict[str, str] | None:
        if len(query) > MAX_REFERENCE_QUERY_LENGTH:
            self._send_json({"error": "reference query is too long"}, status=400)
            return None
        try:
            params = _bounded_query(query, max_fields=len(expected))
        except ValueError:
            self._send_json({"error": "invalid reference query"}, status=400)
            return None
        if set(params) != expected or any(len(values) != 1 for values in params.values()):
            self._send_json({"error": "unsupported or repeated reference query parameter"}, status=400)
            return None
        return {key: values[0] for key, values in params.items()}

    def _send_reference_result(self, payload: dict[str, object]) -> None:
        available = payload.get("available") is True
        encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
        if len(encoded) > MAX_REFERENCE_RESPONSE_BYTES:
            self._send_json({"error": "reference response unavailable"}, status=503)
            return
        self._send_json(payload, status=200 if available else 503)

    def _has_expected_host(self) -> bool:
        """Reject DNS-rebound and ambiguous requests before routing or store access."""
        values = self.headers.get_all("Host", [])
        if len(values) != 1:
            return False
        supplied = values[0]
        if not isinstance(supplied, str) or not 1 <= len(supplied) <= 64:
            return False
        if supplied != supplied.strip():
            return False
        bound_host, bound_port = self.server.server_address[:2]
        expected = {str(bound_host), f"{bound_host}:{bound_port}"}
        if bound_host == "127.0.0.1":
            expected.update({"localhost", f"localhost:{bound_port}"})
        return supplied in expected

    def _sign_in_enabled(self) -> bool:
        return self.http_read_password is not None or self.http_password_verifier is not None

    def _file_inspection_context(self) -> bool:
        # Routing already verified credentials. Opt-out read-only HUD sessions
        # must not acquire this separate file-submission/report capability.
        if not self._sign_in_enabled():
            self._send_json({'error': 'file inspection requires local HUD sign-in',
                             'code': 'file_inspection_sign_in_required'}, status=403)
            return False
        if (self.support_config is None or self.file_inspection is None
                or not _tool_management_user()):
            self._send_json({'error': 'file inspection is unavailable in this HUD'}, status=403)
            return False
        return True

    def _has_operator_http_auth(self, *, redirect: bool = False) -> bool:
        """Require a password only when the operator opted into local sign-in."""
        password = self.http_read_password
        verifier = self.http_password_verifier
        if password is None and verifier is None:
            return True
        if self._has_session_cookie():
            return True
        values = self.headers.get_all("Authorization", [])
        authorized = False

        def verify() -> bool:
            if len(values) != 1 or len(values[0]) > 128 or values[0][:6].lower() != "basic ":
                return False
            try:
                supplied = base64.b64decode(values[0][6:], validate=True)
            except (ValueError, binascii.Error):
                supplied = b""
            if verifier is not None:
                prefix = b"megalodon:"
                return supplied.startswith(prefix) and verifier.verify(supplied[len(prefix):])
            expected = f"megalodon:{password}".encode("ascii")
            return hmac.compare_digest(supplied, expected)

        if values:
            result = self._check_login(verify)
            if result is None:
                self._send_json({"error": "try again shortly"}, status=429,
                                extra_headers={"Retry-After": "30"})
                return False
            authorized = result
        if not authorized:
            if redirect:
                self._send(303, "text/plain; charset=utf-8", b"sign in required",
                           extra_headers={"Location": "/sign-in"})
            else:
                self._send_json({"error": "local dashboard sign-in required"}, status=401)
        return authorized

    def _login_blocked(self) -> bool:
        auth_class = type(self)
        if not auth_class.login_lock.acquire(blocking=False):
            return True
        try:
            return time.monotonic() < auth_class.login_blocked_until
        finally:
            auth_class.login_lock.release()

    def _check_login(self, verify: Callable[[], bool]) -> bool | None:
        """Admit one check; atomically verify and record it, or refuse without waiting."""
        auth_class = type(self)
        if not auth_class.login_lock.acquire(blocking=False):
            return None
        try:
            if time.monotonic() < auth_class.login_blocked_until:
                return None
            valid = False
            try:
                valid = verify()
                return valid
            finally:
                # A verifier exception counts as a refusal and cannot strand the slot.
                if valid:
                    auth_class.login_failures = 0
                else:
                    auth_class.login_failures += 1
                    if auth_class.login_failures >= 5:
                        auth_class.login_failures = 0
                        auth_class.login_blocked_until = time.monotonic() + 30
        finally:
            auth_class.login_lock.release()

    def _has_session_cookie(self) -> bool:
        token = self.http_session_token
        values = self.headers.get_all("Cookie", [])
        if token is None or len(values) != 1 or len(values[0]) > MAX_COOKIE_HEADER_BYTES:
            return False
        name = f"megalodon_session_{self.server.server_port}"
        matches = [part.strip()[len(name) + 1:] for part in values[0].split(";")
                   if part.strip().startswith(name + "=")]
        return len(matches) == 1 and _token_matches(matches[0], token)

    def _sign_in(self) -> None:
        expected_origin = f"http://{self.headers.get('Host')}"
        if (self.headers.get_all("Origin", []) != [expected_origin]
                or self.headers.get_all("X-Megalodon-Sign-In", []) != ["1"]
                or self.headers.get_all("Content-Type", []) != ["application/json"]
                or self.headers.get_all("Transfer-Encoding", [])
                or self.headers.get_all("Content-Encoding", [])):
            self._send_json({"error": "same-origin sign-in required"}, status=403)
            return
        lengths = self.headers.get_all("Content-Length", [])
        if (len(lengths) != 1 or not lengths[0].isascii() or not lengths[0].isdigit()
                or len(lengths[0]) > 3 or not 2 <= int(lengths[0]) <= 256):
            self._send_json({"error": "invalid sign-in request"}, status=400)
            return
        blocked = self._login_blocked()
        try:
            from .ai_provider import _strict_pairs
            self.connection.settimeout(2)
            # Read even when refused: closing with bytes unread resets the connection, and the reply can be lost.
            raw = self.rfile.read(int(lengths[0]))
            body = None if blocked else json.loads(raw.decode("utf-8"), object_pairs_hook=_strict_pairs)
        except (ValueError, UnicodeError, OSError):
            self._send_json({"error": "invalid sign-in request"}, status=400)
            return
        if blocked:
            self._send_json({"error": "try again shortly"}, status=429,
                            extra_headers={"Retry-After": "30"})
            return
        supplied = body.get("password") if type(body) is dict and set(body) == {"password"} else None

        def verify() -> bool:
            valid = False
            if type(supplied) is str and len(supplied) <= 64:
                try:
                    encoded = supplied.encode("ascii")
                except UnicodeError:
                    encoded = b""
                if self.http_password_verifier is not None:
                    valid = self.http_password_verifier.verify(encoded)
                elif self.http_read_password is not None:
                    valid = hmac.compare_digest(encoded, self.http_read_password.encode("ascii"))
            return valid and self.http_session_token is not None

        # Recheck admission after reading the body: the earlier check is only a preflight.
        valid = self._check_login(verify)
        if valid is None:
            self._send_json({"error": "try again shortly"}, status=429,
                            extra_headers={"Retry-After": "30"})
            return
        if not valid:
            self._send_json({"error": "invalid HUD password"}, status=401)
            return
        cookie = (f"megalodon_session_{self.server.server_port}={self.http_session_token}; "
                  "HttpOnly; SameSite=Strict; Path=/")
        self._send_json({"status": "signed_in"}, extra_headers={"Set-Cookie": cookie})

    def _send_json(self, value: object, *, status: int = 200, extra_headers: dict[str, str] | None = None) -> None:
        payload = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
        self._send(status, "application/json; charset=utf-8", payload, extra_headers=extra_headers)

    def _send(
        self, status: int, content_type: str, payload: bytes, *,
        extra_headers: dict[str, str] | None = None,
        map_document: bool = False,
    ) -> None:
        # BaseHTTPRequestHandler.send_header does not reject line breaks.
        # Validate every dynamic header before starting the response.
        content_type = _single_line_header(content_type)
        headers = [(_header_name(name), _single_line_header(value))
                   for name, value in (extra_headers or {}).items()]
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.send_header(
            "Content-Security-Policy",
            ("default-src 'none'; style-src 'self'; script-src 'self'; connect-src 'self'; "
            "img-src 'none'; font-src 'none'; media-src 'none'; object-src 'none'; base-uri 'none'; "
            "frame-src 'none'; frame-ancestors 'self'; form-action 'none'; worker-src 'self'") if map_document else
            ("default-src 'none'; style-src 'self'; script-src 'self'; connect-src 'self'; "
            "img-src 'none'; font-src 'none'; media-src 'none'; object-src 'none'; base-uri 'none'; "
            "frame-src http: https:; frame-ancestors 'none'; form-action 'none'; worker-src 'none'"),
        )
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header(
            "Permissions-Policy",
            "camera=(), geolocation=(), microphone=(), display-capture=(), usb=(), serial=(), hid=(), "
            "bluetooth=(), payment=()",
        )
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "SAMEORIGIN" if map_document else "DENY")
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(payload)

    def version_string(self) -> str:
        """Name the service without disclosing the Python or BaseHTTP version."""
        return "MEGALODON"

    def parse_request(self) -> bool:
        requestline = str(self.raw_requestline, "iso-8859-1").rstrip("\r\n")
        if len(requestline.split()) == 2:
            # A two-word line is an HTTP/0.9 simple request. Refuse it before the
            # stdlib (3.11/3.12) waits for a header block such a client never
            # sends, and answer as HTTP/1.0 so the fixed security headers apply.
            self.command = None
            self.requestline = requestline
            self.request_version = "HTTP/1.0"
            self.close_connection = True
            self.send_error(400)
            return False
        return super().parse_request()

    def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:
        """Refuse malformed or unsupported requests through ``_send`` so the fixed security headers apply."""
        self.close_connection = True
        # 3.11/3.12 refuse a malformed request line while still at their HTTP/0.9
        # default, which would drop the status line and every header.
        if getattr(self, "request_version", "HTTP/0.9") == "HTTP/0.9":
            self.request_version = "HTTP/1.0"
        payload = b"" if self.command == "HEAD" or code < 200 or code in (204, 304) else json.dumps(
            {"error": "request refused"}, separators=(",", ":")).encode()
        self._send(code, "application/json; charset=utf-8", payload, extra_headers={"Connection": "close"})

    def log_message(self, *_: object) -> None:
        return


def _token_matches(supplied: str, expected: str) -> bool:
    """Constant-time compare that refuses, rather than raises on, a non-ASCII header value."""
    return supplied.isascii() and hmac.compare_digest(supplied, expected)


def _single_line_header(value: str) -> str:
    cleaned = value.replace("\r", "").replace("\n", "")
    if cleaned != value:
        raise ValueError("HTTP header contains a line break")
    return cleaned


def _header_name(name: str) -> str:
    if not re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+", name):
        raise ValueError("Invalid HTTP header name")
    return name


def _dashboard_events(store: DashboardReader, limit: int) -> list[dict[str, Any]]:
    """Project stored detections onto the dashboard's minimal read-only contract."""
    return [
        {field: detection[field] for field in DASHBOARD_EVENT_FIELDS}
        for detection in store.recent(limit)
    ]


def _bounded_dashboard_integer(value: int, name: str, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
        raise ValueError(f"{name} must be an integer between {minimum} and {maximum}")
    return value


def loopback_host(host: str, *, allow_remote: bool = False) -> str:
    """Return a numeric IPv4 loopback bind; never resolve a hostname.

    The legacy override is a refusal, not a way to weaken this boundary.
    IPv6 is intentionally refused by this IPv4 HTTP server.
    """
    if allow_remote is not False:
        raise ValueError("dashboard requires loopback; --allow-remote is no longer supported")
    if not isinstance(host, str) or not 1 <= len(host) <= 15:
        raise ValueError("dashboard requires a numeric IPv4 loopback address or localhost")
    if host == "localhost":
        return "127.0.0.1"
    try:
        address = IPv4Address(host)
    except AddressValueError:
        raise ValueError("dashboard requires a numeric IPv4 loopback address or localhost") from None
    if not address.is_loopback:
        raise ValueError("dashboard requires a numeric IPv4 loopback address or localhost")
    return str(address)


def _tool_management_user() -> bool:
    """Fail closed unless this is an ordinary Linux process, including real UID."""
    try:
        return sys.platform.startswith("linux") and os.getuid() != 0 and os.geteuid() != 0
    except (AttributeError, OSError):
        return False


def validate_tool_management_mode(enabled: bool, *, inspect_tools: bool) -> None:
    if type(enabled) is not bool:
        raise ValueError("tool management enablement must be a boolean")
    if enabled:
        if inspect_tools is not True:
            raise ValueError("--enable-tool-management requires the hud command")
        if not _tool_management_user():
            raise ValueError("tool management requires a non-root Linux HUD; do not use sudo")


def _show_http_read_password(password: str | None) -> None:
    """Show a per-launch credential or a no-secret chosen-password notice."""
    try:
        terminal_fd = sys.stdout.fileno()
    except (AttributeError, OSError, ValueError):
        terminal_fd = -1
    if terminal_fd < 0 or not os.isatty(terminal_fd):
        raise ValueError("dashboard sign-in requires an interactive terminal")
    remaining = (
        f"MEGALODON local dashboard sign-in password: "
        f"{password if password is not None else 'your configured HUD password'}\n"
    ).encode("ascii")
    while remaining:
        written = os.write(terminal_fd, remaining)
        if written <= 0:
            raise OSError("dashboard sign-in terminal write failed")
        remaining = remaining[written:]


def _dashboard_javascript(*, pc_counters_available: bool) -> bytes:
    # Capture inert command text once. HTTP input cannot choose an interpreter
    # or checkout, execute commands, or trigger filesystem discovery.
    lifecycle = json.dumps(local_python_lifecycle(), ensure_ascii=True, allow_nan=False)
    launch = json.dumps(local_hud_launch(), ensure_ascii=True, allow_nan=False)
    account_commands = json.dumps(local_account_commands(), ensure_ascii=True, allow_nan=False)
    companion_command = json.dumps(local_companion_command(), ensure_ascii=True, allow_nan=False)
    return (f"const localHudLaunch = {launch};\nconst localAccountCommands = {account_commands};\n"
            f"const localPcCountersAvailable = {json.dumps(pc_counters_available)};\n" + DASHBOARD_JS.replace(
        "const localPythonLifecycle = null;",
        f"const localPythonLifecycle = {lifecycle};",
        1,
    ).replace("const localCompanionCommand = null;", f"const localCompanionCommand = {companion_command};", 1)).encode()


def serve(
    store: DashboardReader, host: str, port: int, *, enabled: bool = True,
    allow_remote: bool = False, offline_summary: dict[str, Any] | None = None,
    advisory_receipt: QwenAdvisoryResult | None = None,
    reference_library: ReferenceLibrary | None = None,
    suricata_db: str | Path | None = None,
    inspect_tools: bool = False, source_available: bool = True,
    refresh_seconds: int = 5, event_limit: int = 50,
    open_browser: bool = False,
    enable_tool_management: bool = False,
    ai_settings: AISettings | None = None,
    ai_receipt_path: Path | None = None,
    ai_blocking: BlockingSettings | None = None,
    ai_internal_networks: tuple[str, ...] = (),
    offline_locations: OfflineLocations | None = None,
    http_password_verifier: PasswordVerifier | None = None,
    require_sign_in: bool = False,
    companion_config: CompanionConfig | None = None,
    runtime_settings=None,
    macos_sample_since: datetime | None = None,
) -> None:
    execution_boundary.require_effects_allowed()
    if not enabled:
        raise ValueError("dashboard is disabled by configuration")
    if http_password_verifier is not None and not isinstance(http_password_verifier, PasswordVerifier):
        raise ValueError("invalid HUD password verifier")
    if not isinstance(require_sign_in, bool):
        raise ValueError("require_sign_in must be a boolean")
    validate_tool_management_mode(enable_tool_management, inspect_tools=inspect_tools)
    refresh_seconds = _bounded_dashboard_integer(
        refresh_seconds, "dashboard refresh_seconds", MIN_REFRESH_SECONDS, MAX_REFRESH_SECONDS
    )
    event_limit = _bounded_dashboard_integer(event_limit, "dashboard event_limit", 1, MAX_EVENT_LIMIT)
    advisory_snapshot = advisory_receipt_snapshot(advisory_receipt)
    ai_operator_token = secrets.token_urlsafe(24) if ai_settings is not None and ai_settings.enabled else None
    install_operator_token = secrets.token_urlsafe(24) if enable_tool_management else None
    host = loopback_host(host, allow_remote=allow_remote)
    # Launcher-only presentation. Never infer sample provenance from the OS,
    # the port, a request parameter, or the size of an existing store.
    macos_sample = macos_sample_since is not None
    if macos_sample and (
        type(macos_sample_since) is not datetime or macos_sample_since.tzinfo is not timezone.utc
        or sys.platform != "darwin" or host != "127.0.0.1" or not require_sign_in
        or http_password_verifier is not None or not source_available or inspect_tools
        or enable_tool_management or companion_config is not None or (ai_settings and ai_settings.enabled)
    ):
        raise ValueError("Mac sample requires a signed-in, read-only Mac evaluation")
    sign_in_enabled = require_sign_in or http_password_verifier is not None
    http_read_password = secrets.token_urlsafe(9) if sign_in_enabled and http_password_verifier is None else None
    http_session_token = secrets.token_urlsafe(32) if sign_in_enabled else None
    setup_evidence = setup_snapshot(inspect_tools=inspect_tools, source_available=source_available)
    from .macos_readiness import MacOSChecks
    macos_checks = MacOSChecks() if sys.platform == "darwin" else None
    suricata_evidence = suricata_snapshot(suricata_db)
    if macos_sample:
        from .dashboard_macos import MACOS_JS
        from .dashboard_macos_sample import SAMPLE_CSS
        javascript = MACOS_JS.encode()
        stylesheet = SAMPLE_CSS.encode()
    else:
        javascript = _dashboard_javascript(pc_counters_available=bool(inspect_tools))
        stylesheet = DashboardHandler.stylesheet
    heartbeat = Heartbeat() if inspect_tools else None
    installer = Installer(on_finish=heartbeat.invalidate) if heartbeat is not None else None
    support_app_launcher = SupportAppLauncher() if heartbeat is not None else None
    companion_automation = CompanionAutomation(companion_config, ai_settings or AISettings()) if companion_config else None
    host_telemetry = HostTelemetry() if inspect_tools else None
    host_checks = HostChecks() if inspect_tools else None
    ways_in = HostChecks(ways_in_view.for_hud, 60, schema=ways_in_view.SCHEMA) if inspect_tools else None
    guardian_screen = GuardianScreen() if inspect_tools and _tool_management_user() else None
    support_startup = (SupportApps(companion_automation, installer=installer,
                               on_finish=heartbeat.invalidate)
                    if heartbeat is not None and _tool_management_user() else None)
    handler = type(
        "BoundDashboardHandler", (DashboardHandler,), {
            "store": store, "offline_summary": offline_summary,
            "advisory_receipt": advisory_snapshot,
            "suricata_evidence": suricata_evidence,
            "reference_library": reference_library, "refresh_seconds": refresh_seconds,
            "event_limit": event_limit,
            "setup_evidence": setup_evidence,
            "local_checks": LocalChecks(store, source_available=source_available) if inspect_tools else None,
            "macos_checks": macos_checks,
            "heartbeat": heartbeat,
            "installer": installer,
            "support_app_launcher": support_app_launcher,
            "tool_management_enabled": enable_tool_management,
            "install_operator_token": install_operator_token,
            "http_read_password": http_read_password,
            "http_password_verifier": http_password_verifier,
            "http_session_token": http_session_token,
            "login_lock": Lock(),
            "login_failures": 0,
            "login_blocked_until": 0.0,
            "macos_sample_since": macos_sample_since,
            "sign_in_page": sign_in_html(macos_sample=macos_sample).encode(),
            "stylesheet": stylesheet,
            "javascript": javascript,
            "ai_settings": ai_settings or AISettings(),
            "ai_receipt_path": ai_receipt_path,
            "ai_operator_token": ai_operator_token,
            "ai_blocking": ai_blocking or BlockingSettings(),
            "ai_internal_networks": tuple(ai_internal_networks),
            "offline_locations": offline_locations,
            "companion_automation": companion_automation,
            "host_telemetry": host_telemetry,
            "host_checks": host_checks,
            "ways_in": ways_in,
            "guardian_screen": guardian_screen,
            "support_startup": support_startup,
        },
    )
    try:
        if inspect_tools and _tool_management_user() and runtime_settings is not None:
            def capture_store_ready():
                evidence = json.loads(handler.setup_evidence)
                evidence["source_status"] = "connected"
                handler.setup_evidence = json.dumps(evidence).encode()
                from .evidence_storage import ManagedDashboardReader
                handler.local_checks = LocalChecks(
                    handler.store, source_available=True,
                    source_check=handler.store.source_status if isinstance(handler.store, ManagedDashboardReader) else None,
                )
            handler.support_config = SupportConfiguration(runtime_settings, companion_automation,
                                                           support_startup, capture_store_ready)
            if sign_in_enabled:
                from .file_inspection import FileInspection
                handler.file_inspection = FileInspection()
            if installer is not None:
                setup = handler.support_config
                installer.busy = lambda: (setup._job['state'] == 'running'
                                          or (support_startup is not None
                                              and support_startup.snapshot()['state'] == 'running'))
            # Setup can pin a local model after launch; the AI panel needs a
            # per-launch token even when the configuration file kept AI off.
            if handler.ai_operator_token is None:
                handler.ai_operator_token = secrets.token_urlsafe(24)
            if heartbeat is not None:heartbeat.model_observer=handler.support_config.model_telemetry.snapshot
            from .operations import Operations
            from .defense import Defense
            handler.operations = Operations(handler.support_config)
            from .evidence_storage import EvidenceStorage,ManagedDashboardReader
            from .network_topology import NetworkTopology
            from .flow_ingestion import FlowIngestor
            from .connection_program import ConnectionPrograms
            handler.evidence=EvidenceStorage(runtime_settings)
            from .lookup_http import Lookups
            handler.lookups=Lookups(runtime_settings,handler.evidence)
            handler.evidence.finding_observer=handler.support_config.notifications.observe
            from .managed_receipts import ManagedReceipts
            if handler.evidence.enabled:
                for channel in ('qwen','defense'):ManagedReceipts(handler.evidence,channel).reconcile_interrupted()
            handler.evidence.telemetry=host_telemetry
            from .reporting import ReportService
            handler.reports=ReportService(handler.evidence)
            handler.support_config.evidence=handler.evidence
            handler.defense = Defense(handler.operations, handler.support_config)
            handler.support_config.capture.evidence=handler.evidence
            handler.flow_ingestor=FlowIngestor(handler.evidence,programs=ConnectionPrograms(),on_flow=lambda row:handler.support_config.connections.observe_summary(row)
                if handler.evidence.recording_mode=='connection_summaries' else None,
                enabled=lambda:handler.support_config.background.snapshot()['enabled'])
            handler.support_config.sensors.flow_ingestor=handler.flow_ingestor
            handler.support_config.sensors.evidence=handler.evidence
            handler.support_config.flow_ingestor=handler.flow_ingestor
            handler.support_config.capture.flow_ingestor=handler.flow_ingestor
            handler.network_topology=NetworkTopology(handler.support_config,handler.operations,evidence=handler.evidence)
            from .knowledge import KnowledgeLibrary
            from .intelligence import IntelligenceService
            handler.knowledge=KnowledgeLibrary()
            from .incident_atlas import IncidentAtlas
            handler.incidents=IncidentAtlas()
            handler.intelligence=IntelligenceService(handler.evidence,handler.knowledge,handler.support_config)
            handler.support_config.knowledge=handler.knowledge
            handler.support_config.intelligence=handler.intelligence
            from .findings_review import FindingsReview
            handler.findings_review = FindingsReview(handler.evidence, handler.intelligence,
                handler.knowledge, handler.support_config, handler.defense)
            handler.evidence.reference_library=handler.knowledge
            handler.reports.intelligence=handler.intelligence
            handler.store=ManagedDashboardReader(handler.evidence)
            handler.local_checks=LocalChecks(
                handler.store,source_available=source_available,
                source_check=handler.store.source_status,
            )
            if hasattr(store,'close'):store.close()
            if companion_automation is not None:companion_automation.evidence=handler.evidence
            if support_startup is not None:
                support_startup.configuration = handler.support_config
        server = ThreadingHTTPServer((host, port), handler)
    except BaseException:
        for component,method in [(handler.file_inspection,'close'),(handler.findings_review,'close'),(handler.intelligence,'close'),(handler.knowledge,'close'),(getattr(handler,'incidents',None),'close'),(handler.support_config,'close'),(handler.defense,'close'),
                (handler.network_topology,'close'),(handler.flow_ingestor,'close'),(handler.reports,'close'),(handler.evidence,'close')]:
            if component is not None:
                try:getattr(component,method)()
                except Exception:pass
        raise
    previous_sigterm = None
    if current_thread() is main_thread():
        previous_sigterm = signal.getsignal(signal.SIGTERM)
        def stop_on_sigterm(_signum, _frame):
            raise KeyboardInterrupt
        signal.signal(signal.SIGTERM, stop_on_sigterm)
    try:
        if handler.evidence is not None:
            handler.evidence.start()
            handler.flow_ingestor.start()
            handler.network_topology.start()
            handler.reports.start()
            handler.knowledge.start()
            handler.incidents.start()
            handler.intelligence.start()
        if handler.support_config is not None:
            handler.support_config.resume()
        if host_telemetry is not None:
            host_telemetry.start()
        if companion_automation is not None:
            companion_automation.start()
        url = f"http://{host}:{port}/"
        if sign_in_enabled:
            _show_http_read_password(http_read_password)
        print(f"MEGALODON dashboard listening on {url}", flush=True)
        if install_operator_token is not None:
            print(f"MEGALODON tool management operator token (this launch only): {install_operator_token}", flush=True)
        if handler.ai_operator_token is not None:
            print(f"MEGALODON AI operator token (this launch only): {handler.ai_operator_token}", flush=True)
        if open_browser:
            def open_bound_dashboard() -> None:
                try:
                    opened = webbrowser.open_new_tab(url)
                except (OSError, webbrowser.Error):
                    opened = False
                if not opened:
                    print(f"Open {url} in your browser.", flush=True)

            Thread(
                target=open_bound_dashboard,
                name="megalodon-browser-open",
                daemon=True,
            ).start()
        server.serve_forever()
    finally:
        if previous_sigterm is not None:
            signal.signal(signal.SIGTERM, previous_sigterm)
        if handler.file_inspection is not None:handler.file_inspection.close()
        if handler.findings_review is not None:handler.findings_review.close()
        if handler.reports is not None:handler.reports.close()
        if handler.intelligence is not None:handler.intelligence.close()
        if handler.knowledge is not None:handler.knowledge.close()
        if getattr(handler,'incidents',None) is not None:handler.incidents.close()
        if handler.support_config is not None:
            try:
                handler.support_config.close()
            except ValueError:
                print("Capture shutdown needs review; check ingestion receipts before restarting capture.", flush=True)
        if handler.defense is not None:
            handler.defense.close()
        if host_telemetry is not None:
            host_telemetry.stop()
        if companion_automation is not None:
            companion_automation.stop()
        if handler.network_topology is not None:handler.network_topology.close()
        if handler.flow_ingestor is not None:handler.flow_ingestor.close()
        if handler.evidence is not None:handler.evidence.close()
        server.server_close()
