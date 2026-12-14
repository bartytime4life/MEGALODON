"""Typed TOML configuration with conservative defaults."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import ipaddress
import tomllib

from .alerts import AlertConfigError, AlertSettings, parse_settings as _alert_settings
from .threat_detector import ThreatDetectionSettings
from .threat_feeds import FeedError, FeedSettings, parse_settings as _feed_settings
from .validation import ValidationError, parse_network, safe_text


@dataclass(frozen=True)
class DetectionSettings:
    syn_flood_window_seconds: int = 10
    syn_flood_threshold: int = 100
    port_scan_window_seconds: int = 5
    port_scan_distinct_ports: int = 20
    dns_query_length: int = 50
    alert_cooldown_seconds: int = 30
    max_tracked_sources: int = 4096
    max_events_per_source_window: int = 4096


@dataclass(frozen=True)
class BlockingSettings:
    enabled: bool = False
    dry_run: bool = True
    auto_block: bool = False
    auto_block_min_severity: str = "CRITICAL"
    timeout_seconds: int = 900
    public_only: bool = True
    allowlist: tuple[ipaddress._BaseNetwork, ...] = field(default_factory=tuple)


@dataclass(frozen=True)
class DashboardSettings:
    enabled: bool = True
    host: str = "127.0.0.1"
    port: int = 8797
    refresh_seconds: int = 5
    event_limit: int = 50
    tool_management: bool = False


def valid_model_name(value):
    import re
    return (type(value) is str and 1 <= len(value) <= 96 and '..' not in value
            and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*(?:/[A-Za-z0-9][A-Za-z0-9._-]*)*(?::[A-Za-z0-9][A-Za-z0-9._-]*)?", value) is not None)


# Closed set of local model runtimes. Every one of them is reached only at a literal loopback address.
AI_RUNTIMES = {"ollama": "Ollama", "llama-cpp": "llama.cpp server", "openai-local": "OpenAI-compatible local server"}
OLLAMA_ENDPOINT = "http://127.0.0.1:11434"


def runtime_port(provider, endpoint) -> int:
    """The one loopback port a supported runtime may use, or ValueError.

    Ollama keeps its fixed address. The other runtimes take ``http://127.0.0.1:PORT`` with an unprivileged port
    that is not Ollama's, so a setting can never point one adapter at another runtime's listener by accident.
    """
    import re
    if type(provider) is not str or provider not in AI_RUNTIMES or type(endpoint) is not str:
        raise ValueError("unsupported local runtime")
    if provider == "ollama":
        if endpoint != OLLAMA_ENDPOINT:
            raise ValueError("Ollama must use its fixed loopback address")
        return 11434
    match = re.fullmatch(r"http://127\.0\.0\.1:([1-9][0-9]{3,4})", endpoint)
    port = int(match.group(1)) if match else 0
    if not 1024 <= port <= 65535 or port == 11434:
        raise ValueError("local runtime endpoint must be http://127.0.0.1:PORT")
    return port


@dataclass(frozen=True)
class AISettings:
    enabled: bool = False
    provider: str = "ollama"
    endpoint: str = "http://127.0.0.1:11434"
    model: str = "qwen2.5:7b-instruct-fp16"
    model_digest: str = "59805ce4a4046be2d8f63231a78daacd2e66f5dccf1a64d0d138ebeeb26ff16c"
    timeout_seconds: int = 300
    max_context: int = 2048
    compute_mode: str = "cpu"
    keep_warm: bool = False


DEFAULT_MAX_DATABASE_BYTES = 256 * 1024 * 1024
MIN_MAX_DATABASE_BYTES = 1 * 1024 * 1024
MAX_MAX_DATABASE_BYTES = 4 * 1024 * 1024 * 1024


@dataclass(frozen=True)
class StorageSettings:
    max_database_bytes: int = DEFAULT_MAX_DATABASE_BYTES


@dataclass(frozen=True)
class Settings:
    name: str = "MEGALODON"
    db_path: Path = Path("data/megalodon.db")
    log_level: str = "INFO"
    capture_source: str = "sample"
    interface: str = ""
    detection: DetectionSettings = field(default_factory=DetectionSettings)
    blocking: BlockingSettings = field(default_factory=BlockingSettings)
    storage: StorageSettings = field(default_factory=StorageSettings)
    dashboard: DashboardSettings = field(default_factory=DashboardSettings)
    ai: AISettings = field(default_factory=AISettings)
    threat: ThreatDetectionSettings = field(default_factory=ThreatDetectionSettings)
    alerts: AlertSettings = field(default_factory=AlertSettings)
    feeds: FeedSettings = field(default_factory=FeedSettings)


def _threat_settings(raw: dict[str, object]) -> ThreatDetectionSettings:
    """Typed [threat_detection] table; unknown keys refuse rather than being ignored."""
    defaults = ThreatDetectionSettings()
    known = set(defaults.__dataclass_fields__)
    unknown = set(raw) - known
    if unknown:
        raise ValidationError(
            "threat_detection contains unsupported settings: " + ", ".join(sorted(unknown))
        )
    values: dict[str, object] = {}
    for name in known:
        if name not in raw:
            continue
        value = raw[name]
        default = getattr(defaults, name)
        if isinstance(default, bool):
            values[name] = _boolean(value, f"threat_detection.{name}")
        elif isinstance(default, int):
            if isinstance(value, bool) or not isinstance(value, int):
                raise ValidationError(f"threat_detection.{name} must be an integer")
            values[name] = value
        elif isinstance(default, tuple):
            if not isinstance(value, list):
                raise ValidationError(f"threat_detection.{name} must be a TOML array")
            values[name] = tuple(value)
        elif name == "watchlist_severity":
            values[name] = _text(value, "threat_detection.watchlist_severity", 16).upper()
        else:
            values[name] = _text(value, f"threat_detection.{name}", 1024, allow_empty=True)
    try:
        return ThreatDetectionSettings(**values)
    except ValueError as exc:
        raise ValidationError(str(exc)) from None


DEFAULT_ALLOWLIST = (
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "::1/128",
    "fc00::/7",
)

MAX_DETECTION_WINDOW_SECONDS = 3600
MAX_DETECTION_THRESHOLD = 65536
MAX_DNS_QUERY_LENGTH = 65535
MAX_ALERT_COOLDOWN_SECONDS = 86400
MAX_TRACKED_SOURCES = 65536
MAX_EVENTS_PER_SOURCE_WINDOW = 65536
MAX_BLOCK_TIMEOUT_SECONDS = 604800


def _table(value: object, name: str) -> dict[str, object]:
    if not isinstance(value, dict):
        raise ValidationError(f"{name} must be a TOML table")
    return value


def _text(
    value: object,
    name: str,
    maximum: int,
    *,
    allow_empty: bool = False,
) -> str:
    parsed = safe_text(value, name, maximum).strip()
    if not parsed and not allow_empty:
        raise ValidationError(f"{name} must not be empty")
    return parsed


def _boolean(value: object, name: str) -> bool:
    if not isinstance(value, bool):
        raise ValidationError(f"{name} must be a TOML boolean")
    return value


def _bounded_integer(value: object, name: str, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValidationError(f"{name} must be an integer")
    if not minimum <= value <= maximum:
        raise ValidationError(f"{name} must be between {minimum} and {maximum}")
    return value


def load_settings(path: str | Path | None = None) -> Settings:
    if path is None:
        raw: dict[str, object] = {}
    else:
        config_path = Path(path)
        with config_path.open("rb") as handle:
            try:
                raw = tomllib.load(handle)
            except (ValueError, RecursionError) as exc:
                # A settings file that does not parse is a settings error, as a bad value is: callers report it.
                # Python's TOML reader recurses: arrays or tables nested about 500 deep raise RecursionError.
                # ValueError: a decoding error, and a whole number past 4300 digits, which Python will not make an int.
                raise ValidationError(f"{config_path} is not valid TOML: {exc}") from None

    return _settings_from_mapping(raw)


def _settings_from_mapping(raw: dict[str, object]) -> Settings:
    """Shared typed validation; no paths are opened or runtime services started."""
    app = _table(raw.get("app", {}), "app")
    capture = _table(raw.get("capture", {}), "capture")
    detection = _table(raw.get("detection", {}), "detection")
    blocking = _table(raw.get("blocking", {}), "blocking")
    dashboard = _table(raw.get("dashboard", {}), "dashboard")
    storage = _table(raw.get("storage", {}), "storage")
    ai = _table(raw.get("ai", {}), "ai")
    if set(ai) - {"enabled", "provider", "endpoint", "model", "model_digest", "timeout_seconds", "max_context", "compute_mode", "keep_warm"}:
        raise ValidationError("ai contains unsupported settings")
    provider, endpoint = ai.get("provider", "ollama"), ai.get("endpoint", OLLAMA_ENDPOINT)
    try:
        runtime_port(provider, endpoint)
    except ValueError:
        raise ValidationError("ai provider must be Ollama at literal loopback, or llama-cpp or openai-local at "
                              "http://127.0.0.1:PORT") from None
    import re
    model = _text(ai.get("model", AISettings.model), "ai.model", 96)
    digest = _text(ai.get("model_digest", AISettings.model_digest), "ai.model_digest", 64)
    if not valid_model_name(model) or re.fullmatch(r"[a-f0-9]{64}", digest) is None:
        raise ValidationError("ai model or digest is invalid")

    if ai.get("compute_mode", "cpu") not in ("cpu", "auto"):
        raise ValidationError("ai.compute_mode must be cpu or auto")

    allowlist_values = blocking.get("allowlist", list(DEFAULT_ALLOWLIST))
    if not isinstance(allowlist_values, list) or not all(
        isinstance(item, str) for item in allowlist_values
    ):
        raise ValidationError("blocking.allowlist must be an array of network strings")
    allowlist = tuple(parse_network(item) for item in allowlist_values)
    severity = _text(
        blocking.get("auto_block_min_severity", "CRITICAL"),
        "blocking.auto_block_min_severity",
        16,
    ).upper()
    if severity not in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}:
        raise ValidationError("auto_block_min_severity must be LOW, MEDIUM, HIGH, or CRITICAL")
    blocking_enabled = _boolean(blocking.get("enabled", False), "blocking.enabled")
    blocking_dry_run = _boolean(blocking.get("dry_run", True), "blocking.dry_run")
    auto_block = _boolean(blocking.get("auto_block", False), "blocking.auto_block")
    if auto_block and not blocking_dry_run:
        raise ValidationError(
            "live firewall application is unsupported in this evaluation release; "
            "keep blocking.dry_run true"
        )

    port = _bounded_integer(dashboard.get("port", 8797), "dashboard.port", 1, 65535)
    max_database_bytes = _bounded_integer(
        storage.get("max_database_bytes", DEFAULT_MAX_DATABASE_BYTES),
        "storage.max_database_bytes",
        MIN_MAX_DATABASE_BYTES,
        MAX_MAX_DATABASE_BYTES,
    )
    max_events_per_source_window = _bounded_integer(
        detection.get("max_events_per_source_window", 4096),
        "detection.max_events_per_source_window",
        1,
        MAX_EVENTS_PER_SOURCE_WINDOW,
    )
    syn_flood_threshold = _bounded_integer(
        detection.get("syn_flood_threshold", 100),
        "detection.syn_flood_threshold",
        1,
        MAX_DETECTION_THRESHOLD,
    )
    port_scan_distinct_ports = _bounded_integer(
        detection.get("port_scan_distinct_ports", 20),
        "detection.port_scan_distinct_ports",
        1,
        MAX_DETECTION_THRESHOLD,
    )
    if syn_flood_threshold > max_events_per_source_window:
        raise ValidationError(
            "detection.syn_flood_threshold must not exceed "
            "detection.max_events_per_source_window"
        )
    if port_scan_distinct_ports > max_events_per_source_window:
        raise ValidationError(
            "detection.port_scan_distinct_ports must not exceed "
            "detection.max_events_per_source_window"
        )

    name = _text(app.get("name", "MEGALODON"), "app.name", 64)
    db_path = _text(app.get("db_path", "data/megalodon.db"), "app.db_path", 1024)
    log_level = _text(app.get("log_level", "INFO"), "app.log_level", 16).upper()
    if log_level not in {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}:
        raise ValidationError("app.log_level must be DEBUG, INFO, WARNING, ERROR, or CRITICAL")
    capture_source = _text(capture.get("source", "sample"), "capture.source", 16).lower()
    if capture_source not in {"sample", "jsonl", "scapy"}:
        raise ValidationError("capture.source must be sample, jsonl, or scapy")

    return Settings(
        name=name,
        db_path=Path(db_path),
        log_level=log_level,
        capture_source=capture_source,
        interface=_text(capture.get("interface", ""), "capture.interface", 64, allow_empty=True),
        detection=DetectionSettings(
            syn_flood_window_seconds=_bounded_integer(
                detection.get("syn_flood_window_seconds", 10),
                "detection.syn_flood_window_seconds",
                1,
                MAX_DETECTION_WINDOW_SECONDS,
            ),
            syn_flood_threshold=syn_flood_threshold,
            port_scan_window_seconds=_bounded_integer(
                detection.get("port_scan_window_seconds", 5),
                "detection.port_scan_window_seconds",
                1,
                MAX_DETECTION_WINDOW_SECONDS,
            ),
            port_scan_distinct_ports=port_scan_distinct_ports,
            dns_query_length=_bounded_integer(
                detection.get("dns_query_length", 50),
                "detection.dns_query_length",
                1,
                MAX_DNS_QUERY_LENGTH,
            ),
            alert_cooldown_seconds=_bounded_integer(
                detection.get("alert_cooldown_seconds", 30),
                "detection.alert_cooldown_seconds",
                1,
                MAX_ALERT_COOLDOWN_SECONDS,
            ),
            max_tracked_sources=_bounded_integer(
                detection.get("max_tracked_sources", 4096),
                "detection.max_tracked_sources",
                1,
                MAX_TRACKED_SOURCES,
            ),
            max_events_per_source_window=max_events_per_source_window,
        ),
        blocking=BlockingSettings(
            enabled=blocking_enabled,
            dry_run=blocking_dry_run,
            auto_block=auto_block,
            auto_block_min_severity=severity,
            timeout_seconds=_bounded_integer(
                blocking.get("timeout_seconds", 900),
                "blocking.timeout_seconds",
                1,
                MAX_BLOCK_TIMEOUT_SECONDS,
            ),
            public_only=_boolean(blocking.get("public_only", True), "blocking.public_only"),
            allowlist=allowlist,
        ),
        storage=StorageSettings(max_database_bytes=max_database_bytes),
        dashboard=DashboardSettings(
            enabled=_boolean(dashboard.get("enabled", True), "dashboard.enabled"),
            host=_text(dashboard.get("host", "127.0.0.1"), "dashboard.host", 253),
            port=port,
            refresh_seconds=_bounded_integer(
                dashboard.get("refresh_seconds", 5), "dashboard.refresh_seconds", 2, 300
            ),
            event_limit=_bounded_integer(dashboard.get("event_limit", 50), "dashboard.event_limit", 1, 200),
            tool_management=_boolean(dashboard.get("tool_management", False), "dashboard.tool_management"),
        ),
        ai=AISettings(
            enabled=_boolean(ai.get("enabled", False), "ai.enabled"),
            provider=provider, endpoint=endpoint,
            model=model, model_digest=digest, compute_mode=ai.get("compute_mode", "cpu"),
            timeout_seconds=_bounded_integer(ai.get("timeout_seconds", 300), "ai.timeout_seconds", 1, 1800),
            max_context=_bounded_integer(ai.get("max_context", 2048), "ai.max_context", 256, 4096),
            keep_warm=_boolean(ai.get("keep_warm", False), "ai.keep_warm"),
        ),
        threat=_threat_settings(_table(raw.get("threat_detection", {}), "threat_detection")),
        alerts=_alerts(raw.get("alerts", {})),
        feeds=_feeds(raw.get("feeds", {})),
    )


def _feeds(raw: object) -> FeedSettings:
    try:
        return _feed_settings(raw)
    except FeedError as exc:
        raise ValidationError(str(exc)) from None


def _alerts(raw: object) -> AlertSettings:
    try:
        return _alert_settings(raw)
    except AlertConfigError as exc:
        raise ValidationError(str(exc)) from None
