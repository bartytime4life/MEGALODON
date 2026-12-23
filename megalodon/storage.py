"""Small auditable SQLite store; no packet payloads are written."""

from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
import errno
import hashlib
import hmac
import json
import os
from pathlib import Path
import sqlite3
import stat
import sys
from threading import RLock
from time import monotonic, sleep
from typing import Any, ClassVar

from .execution_boundary import require_effects_allowed
from .models import ActionRecord, DetectionResult, PacketEvent
from .rule_catalog import ALL_RULE_IDS
from .validation import (
    parse_nonnegative_int,
    parse_timestamp,
    SQLITE_INTEGER_MAX,
    validate_metadata,
    validate_packet_metadata,
)


SCHEMA_VERSION = 3
MIGRATION_BACKUP_SUFFIX = ".pre-v3.bak"
MINIMUM_READ_ONLY_WAL_SQLITE = (3, 22, 0)
DASHBOARD_QUERY_SECONDS = 1.0
DASHBOARD_QUERY_VM_STEPS = 1_000_000
DASHBOARD_QUERY_PROGRESS_STEPS = 1_000
DASHBOARD_READ_LOCK_SECONDS = 0.25
DASHBOARD_SQLITE_BUSY_SECONDS = 0.25

SCHEMA_V1_STATEMENTS = (
    """CREATE TABLE events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    observed_at TEXT NOT NULL,
    src_ip TEXT NOT NULL,
    dst_ip TEXT NOT NULL,
    protocol TEXT NOT NULL,
    src_port INTEGER,
    dst_port INTEGER,
    tcp_flags TEXT NOT NULL,
    dns_query_length INTEGER,
    byte_count INTEGER NOT NULL,
    interface TEXT,
    metadata_json TEXT NOT NULL
)""",
    "CREATE INDEX idx_events_observed_at ON events(observed_at)",
    "CREATE INDEX idx_events_src_ip ON events(src_ip)",
    """CREATE TABLE detections (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id INTEGER NOT NULL REFERENCES events(id),
    detected_at TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    severity TEXT NOT NULL,
    src_ip TEXT NOT NULL,
    dst_ip TEXT NOT NULL,
    message TEXT NOT NULL,
    evidence_json TEXT NOT NULL,
    recommendation TEXT NOT NULL,
    suppressed_reason TEXT
)""",
    "CREATE INDEX idx_detections_detected_at ON detections(detected_at)",
    """CREATE TABLE actions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    status TEXT NOT NULL,
    reason TEXT NOT NULL,
    expires_at TEXT,
    details_json TEXT NOT NULL
)""",
    "CREATE INDEX idx_actions_created_at ON actions(created_at)",
)

SCHEMA_V2_STATEMENTS = (
    """CREATE TABLE ingestion_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    source TEXT NOT NULL,
    status TEXT NOT NULL,
    processed_count INTEGER NOT NULL,
    detection_count INTEGER NOT NULL,
    failure_code TEXT
)""",
    "CREATE INDEX idx_ingestion_runs_started_at ON ingestion_runs(started_at)",
    """CREATE TABLE ingestion_run_events (
    run_id INTEGER NOT NULL REFERENCES ingestion_runs(id),
    event_id INTEGER NOT NULL UNIQUE REFERENCES events(id) ON DELETE CASCADE,
    PRIMARY KEY (run_id, event_id)
)""",
)

SCHEMA_V3_STATEMENTS = (
    "CREATE INDEX idx_detections_event_id ON detections(event_id)",
    """CREATE TABLE ingestion_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    source TEXT NOT NULL,
    status TEXT NOT NULL,
    processed_count INTEGER NOT NULL,
    detection_count INTEGER NOT NULL,
    action_count INTEGER NOT NULL DEFAULT 0 CHECK(action_count >= 0),
    receipt_version INTEGER NOT NULL DEFAULT 3 CHECK(receipt_version IN (2, 3)),
    failure_code TEXT,
    termination_reason TEXT CHECK(
        termination_reason IS NULL OR termination_reason IN (
            'source_exhausted', 'event_limit_reached', 'interrupted',
            'failed', 'reconciliation_required'
        )
    ),
    CHECK(source IN ('sample', 'jsonl', 'scapy')),
    CHECK(status IN (
        'running', 'completed', 'incomplete', 'failed',
        'reconciliation_required'
    )),
    CHECK(processed_count >= 0),
    CHECK(detection_count >= 0),
    CHECK(
        failure_code IS NULL OR failure_code IN (
            'CAPTURE_ERROR', 'INTERRUPTED', 'IO_ERROR', 'STORAGE_ERROR',
            'VALIDATION_ERROR'
        )
    ),
    CHECK(
        (
            receipt_version = 2 AND termination_reason IS NULL AND
            (
                (status = 'running' AND finished_at IS NULL AND failure_code IS NULL) OR
                (status = 'completed' AND finished_at IS NOT NULL AND failure_code IS NULL) OR
                (status = 'failed' AND finished_at IS NOT NULL AND failure_code IS NOT NULL)
            )
        ) OR
        (
            receipt_version = 3 AND
            (
                (status = 'running' AND finished_at IS NULL AND failure_code IS NULL AND termination_reason IS NULL) OR
                (status = 'completed' AND finished_at IS NOT NULL AND failure_code IS NULL AND termination_reason IS 'source_exhausted') OR
                (status = 'incomplete' AND finished_at IS NOT NULL AND failure_code IS NULL AND termination_reason IS 'event_limit_reached') OR
                (status = 'failed' AND finished_at IS NOT NULL AND failure_code IS 'INTERRUPTED' AND termination_reason IS 'interrupted') OR
                (status = 'failed' AND finished_at IS NOT NULL AND failure_code IS NOT NULL AND failure_code IN ('CAPTURE_ERROR', 'IO_ERROR', 'STORAGE_ERROR', 'VALIDATION_ERROR') AND termination_reason IS 'failed') OR
                (status = 'reconciliation_required' AND finished_at IS NULL AND failure_code IS NULL AND termination_reason IS 'reconciliation_required')
            )
        )
    )
)""",
    "CREATE INDEX idx_ingestion_runs_started_at ON ingestion_runs(started_at)",
    "CREATE INDEX idx_ingestion_runs_status ON ingestion_runs(status)",
    """CREATE TABLE ingestion_run_events (
    run_id INTEGER NOT NULL REFERENCES ingestion_runs(id),
    event_id INTEGER NOT NULL UNIQUE REFERENCES events(id) ON DELETE CASCADE,
    PRIMARY KEY (run_id, event_id)
)""",
    """CREATE TABLE detection_actions (
    detection_id INTEGER NOT NULL UNIQUE REFERENCES detections(id) ON DELETE CASCADE,
    action_id INTEGER NOT NULL UNIQUE REFERENCES actions(id) ON DELETE CASCADE,
    PRIMARY KEY (detection_id, action_id)
)""",
)

_TABLE_COLUMNS_V1 = {
    "events": (
        ("id", "INTEGER", 0, 1),
        ("observed_at", "TEXT", 1, 0),
        ("src_ip", "TEXT", 1, 0),
        ("dst_ip", "TEXT", 1, 0),
        ("protocol", "TEXT", 1, 0),
        ("src_port", "INTEGER", 0, 0),
        ("dst_port", "INTEGER", 0, 0),
        ("tcp_flags", "TEXT", 1, 0),
        ("dns_query_length", "INTEGER", 0, 0),
        ("byte_count", "INTEGER", 1, 0),
        ("interface", "TEXT", 0, 0),
        ("metadata_json", "TEXT", 1, 0),
    ),
    "detections": (
        ("id", "INTEGER", 0, 1),
        ("event_id", "INTEGER", 1, 0),
        ("detected_at", "TEXT", 1, 0),
        ("rule_id", "TEXT", 1, 0),
        ("severity", "TEXT", 1, 0),
        ("src_ip", "TEXT", 1, 0),
        ("dst_ip", "TEXT", 1, 0),
        ("message", "TEXT", 1, 0),
        ("evidence_json", "TEXT", 1, 0),
        ("recommendation", "TEXT", 1, 0),
        ("suppressed_reason", "TEXT", 0, 0),
    ),
    "actions": (
        ("id", "INTEGER", 0, 1),
        ("created_at", "TEXT", 1, 0),
        ("action", "TEXT", 1, 0),
        ("target", "TEXT", 1, 0),
        ("status", "TEXT", 1, 0),
        ("reason", "TEXT", 1, 0),
        ("expires_at", "TEXT", 0, 0),
        ("details_json", "TEXT", 1, 0),
    ),
}

_TABLE_COLUMNS_V2 = {
    **_TABLE_COLUMNS_V1,
    "ingestion_runs": (
        ("id", "INTEGER", 0, 1),
        ("started_at", "TEXT", 1, 0),
        ("finished_at", "TEXT", 0, 0),
        ("source", "TEXT", 1, 0),
        ("status", "TEXT", 1, 0),
        ("processed_count", "INTEGER", 1, 0),
        ("detection_count", "INTEGER", 1, 0),
        ("failure_code", "TEXT", 0, 0),
    ),
    "ingestion_run_events": (
        ("run_id", "INTEGER", 1, 1),
        ("event_id", "INTEGER", 1, 2),
    ),
}

_TABLE_COLUMNS_V3 = {
    **_TABLE_COLUMNS_V1,
    "ingestion_runs": (
        ("id", "INTEGER", 0, 1),
        ("started_at", "TEXT", 1, 0),
        ("finished_at", "TEXT", 0, 0),
        ("source", "TEXT", 1, 0),
        ("status", "TEXT", 1, 0),
        ("processed_count", "INTEGER", 1, 0),
        ("detection_count", "INTEGER", 1, 0),
        ("action_count", "INTEGER", 1, 0),
        ("receipt_version", "INTEGER", 1, 0),
        ("failure_code", "TEXT", 0, 0),
        ("termination_reason", "TEXT", 0, 0),
    ),
    "ingestion_run_events": (
        ("run_id", "INTEGER", 1, 1),
        ("event_id", "INTEGER", 1, 2),
    ),
    "detection_actions": (
        ("detection_id", "INTEGER", 1, 1),
        ("action_id", "INTEGER", 1, 2),
    ),
}

_INDEX_COLUMNS_V1 = {
    "idx_events_observed_at": ("events", ("observed_at",)),
    "idx_events_src_ip": ("events", ("src_ip",)),
    "idx_detections_detected_at": ("detections", ("detected_at",)),
    "idx_actions_created_at": ("actions", ("created_at",)),
}

_INDEX_COLUMNS_V2 = {
    **_INDEX_COLUMNS_V1,
    "idx_ingestion_runs_started_at": ("ingestion_runs", ("started_at",)),
}

_INDEX_COLUMNS_V3 = {
    **_INDEX_COLUMNS_V1,
    "idx_detections_event_id": ("detections", ("event_id",)),
    "idx_ingestion_runs_started_at": ("ingestion_runs", ("started_at",)),
    "idx_ingestion_runs_status": ("ingestion_runs", ("status",)),
}

_UNIQUE_INDEXES_V1 = {table: set() for table in _TABLE_COLUMNS_V1}

_UNIQUE_INDEXES_V2 = {
    **_UNIQUE_INDEXES_V1,
    "ingestion_runs": set(),
    "ingestion_run_events": {
        ("pk", ("run_id", "event_id")),
        ("u", ("event_id",)),
    },
}

_UNIQUE_INDEXES_V3 = {
    **_UNIQUE_INDEXES_V1,
    "ingestion_runs": set(),
    "ingestion_run_events": {
        ("pk", ("run_id", "event_id")),
        ("u", ("event_id",)),
    },
    "detection_actions": {
        ("pk", ("detection_id", "action_id")),
        ("u", ("detection_id",)),
        ("u", ("action_id",)),
    },
}

_FOREIGN_KEYS_V1 = {
    "events": set(),
    "detections": {("events", "event_id", "id", "NO ACTION")},
    "actions": set(),
}

_FOREIGN_KEYS_V2 = {
    **_FOREIGN_KEYS_V1,
    "ingestion_runs": set(),
    "ingestion_run_events": {
        ("ingestion_runs", "run_id", "id", "NO ACTION"),
        ("events", "event_id", "id", "CASCADE"),
    },
}

_FOREIGN_KEYS_V3 = {
    **_FOREIGN_KEYS_V1,
    "ingestion_runs": set(),
    "ingestion_run_events": {
        ("ingestion_runs", "run_id", "id", "NO ACTION"),
        ("events", "event_id", "id", "CASCADE"),
    },
    "detection_actions": {
        ("detections", "detection_id", "id", "CASCADE"),
        ("actions", "action_id", "id", "CASCADE"),
    },
}

INGESTION_SOURCES = frozenset({"sample", "jsonl", "scapy"})
INGESTION_FAILURE_CODES = frozenset(
    {"CAPTURE_ERROR", "INTERRUPTED", "IO_ERROR", "STORAGE_ERROR", "VALIDATION_ERROR"}
)
INGESTION_TERMINATION_REASONS = frozenset(
    {
        "source_exhausted",
        "event_limit_reached",
        "interrupted",
        "failed",
        "reconciliation_required",
    }
)
# Every rule in the catalog can fire on the same packet, at most once each (a scan, a sweep, a flood and a decoy
# crossed together): an event's bundle holds all of them. A smaller bound let one crafted packet fail the run.
MAX_DETECTIONS_PER_EVENT = len(ALL_RULE_IDS)
RECONCILIATION_REQUIRED = "INGESTION_RUN:RECONCILIATION_REQUIRED"

PRIVATE_DIRECTORY_MODE = 0o700
PRIVATE_DATABASE_MODE = 0o600
TOP_LEVEL_SYSTEM_ALIASES = ("etc", "tmp", "var")
DEFAULT_MAX_DATABASE_BYTES = 256 * 1024 * 1024
MAX_MAX_DATABASE_BYTES = 4 * 1024 * 1024 * 1024
CAPACITY_RESERVE_BYTES = 256 * 1024
DEFAULT_RETENTION_BATCH_ROWS = 100
MAX_RETENTION_BATCH_ROWS = 256
RETENTION_RECEIPT_VERSION = "retention-purge-v1"
RETENTION_RECONCILIATION_REQUIRED = "RETENTION:RECONCILIATION_REQUIRED"
RETENTION_RECONCILIATION_EVIDENCE_HELD = "RETENTION:RECONCILIATION_EVIDENCE_HELD"
# Fresh, fully re-verified connection attempts made when a Store open sees
# activity it cannot attribute (see _connect_verified_sqlite).
_VERIFIED_CONNECT_ATTEMPTS = 3
# How long Store waits, re-verifying each attempt from scratch, for other
# openers' sidecar churn to settle before refusing DIRECTORY_CHANGED.
_DIRECTORY_SETTLE_SECONDS = 10.0
# The same settle loop for a DashboardStore open. Readers open per HUD request
# (sometimes under a caller's lock), so the bound stays within the dashboard's
# one-second query budget; ordinary writer churn settles in milliseconds.
_DASHBOARD_SETTLE_SECONDS = 1.0
_DASHBOARD_SETTLING_ERRORS = frozenset(
    {"DASHBOARD_STORE:DIRECTORY_CHANGED", "DASHBOARD_STORE:UNSAFE_SIDECAR_STATE"}
)
_SQLITE_SIDECAR_SUFFIXES = ("-wal", "-shm", "-journal")
_SIDECAR_LOOKUP_ATTEMPTS = 8


class StorageSchemaError(ValueError):
    """The selected database cannot safely satisfy this storage schema."""


class IngestionRunError(ValueError):
    """An ingestion run transition or association is invalid."""


class StorageCapacityError(sqlite3.OperationalError):
    """The configured storage high-water stop refused an intake write."""


class RetentionError(ValueError):
    """A retention preview or bounded purge request failed closed."""


def _validate_schema(
    connection,
    tables,
    indexes,
    foreign_keys,
    unique_indexes,
    schema_statements,
) -> None:
    expected_objects = {
        *(("table", table, table) for table in tables),
        *(("index", index, table) for index, (table, _) in indexes.items()),
    }
    actual_objects = {
        (str(row[0]), str(row[1]), str(row[2]))
        for row in connection.execute(
            "SELECT type, name, tbl_name FROM sqlite_schema"
        )
        if not str(row[1]).startswith("sqlite_")
    }
    if actual_objects != expected_objects:
        raise StorageSchemaError("STORAGE_SCHEMA:INCOMPATIBLE")

    expected_sql = {
        statement.split()[2]: " ".join(statement.split())
        for statement in schema_statements
    }
    actual_sql = {
        str(row[0]): " ".join(str(row[1]).split())
        for row in connection.execute(
            "SELECT name, sql FROM sqlite_schema WHERE sql IS NOT NULL"
        )
        if not str(row[0]).startswith("sqlite_")
    }
    if actual_sql != expected_sql:
        raise StorageSchemaError("STORAGE_SCHEMA:INCOMPATIBLE")

    for table, expected in tables.items():
        actual = tuple(
            (str(row[1]), str(row[2]).upper(), int(row[3]), int(row[5]))
            for row in connection.execute(f'PRAGMA table_info("{table}")')
        )
        if actual != expected:
            raise StorageSchemaError("STORAGE_SCHEMA:INCOMPATIBLE")

    for table, expected in foreign_keys.items():
        actual = {
            (str(row[2]), str(row[3]), str(row[4]), str(row[6]))
            for row in connection.execute(f'PRAGMA foreign_key_list("{table}")')
        }
        if actual != expected:
            raise StorageSchemaError("STORAGE_SCHEMA:INCOMPATIBLE")

    for index, (table, expected_columns) in indexes.items():
        actual_indexes = {
            str(row[1]): (int(row[2]), str(row[3]))
            for row in connection.execute(f'PRAGMA index_list("{table}")')
        }
        if actual_indexes.get(index) != (0, "c"):
            raise StorageSchemaError("STORAGE_SCHEMA:INCOMPATIBLE")
        columns = tuple(
            str(row[2])
            for row in connection.execute(f'PRAGMA index_info("{index}")')
        )
        if columns != expected_columns:
            raise StorageSchemaError("STORAGE_SCHEMA:INCOMPATIBLE")

    for table, expected in unique_indexes.items():
        actual = set()
        for row in connection.execute(f'PRAGMA index_list("{table}")'):
            if int(row[2]) != 1:
                continue
            columns = tuple(
                str(column[2])
                for column in connection.execute(
                    f'PRAGMA index_info("{str(row[1])}")'
                )
            )
            actual.add((str(row[3]), columns))
        if actual != expected:
            raise StorageSchemaError("STORAGE_SCHEMA:INCOMPATIBLE")


def _schema_objects(connection) -> set[tuple[str, str, str]]:
    return {
        (str(row[0]), str(row[1]), str(row[2]))
        for row in connection.execute(
            "SELECT type, name, tbl_name FROM sqlite_schema"
        )
        if not str(row[1]).startswith("sqlite_")
    }


def _descriptor_database_path(descriptor: int, fallback: Path) -> str:
    if os.name == "posix":
        for directory in ("/proc/self/fd", "/dev/fd"):
            candidate = Path(directory) / str(descriptor)
            if candidate.exists():
                return str(candidate)
    return str(fallback)


def _anchored_database_path(
    descriptor: int, fallback: Path, prefix: str
) -> Path:
    """Return an SQLite path bound to an already-open file where supported."""

    candidate = Path(_descriptor_database_path(descriptor, fallback))
    if os.name == "posix" and candidate == fallback:
        _raise_path_error(prefix, "DESCRIPTOR_PATH_UNAVAILABLE")
    return candidate


def _writable_sqlite_connection_path(
    descriptor: int, expected: Path, prefix: str
) -> tuple[Path, Path | None]:
    """Choose a writable SQLite path without weakening descriptor admission.

    Linux passes SQLite the descriptor pathname. That does not pin the open:
    SQLite reads the /proc/self/fd link and reopens the pathname it names, so
    an ancestor swapped in between can substitute another file. Native Darwin
    accepts the database descriptor for reads but cannot create the rollback
    journal through /dev/fd/N (SQLITE_CANTOPEN); there, use only the
    already-canonicalized, owner-private admitted pathname after proving it
    still names the exact open descriptor. Either way, SQLite resolves a
    pathname after these checks, so a writable connection must be made through
    _connect_verified_sqlite. The returned optional anchor tells
    _validate_connection_path which pathname SQLite is permitted to report.
    """

    anchor = _anchored_database_path(descriptor, expected, prefix)
    if sys.platform != "darwin":
        return anchor, anchor
    if not _path_matches_descriptor(expected, descriptor):
        _raise_path_error(prefix, "DATABASE_CHANGED")
    return expected, None


def _connect_darwin_admitted_sqlite(
    path: Path,
    descriptor: int,
    directory_descriptor: int | None,
    parameters: str,
    prefix: str,
    **kwargs: Any,
) -> tuple[sqlite3.Connection, Path]:
    """Open an admitted database by its canonical pathname on native Darwin.

    Darwin SQLite cannot coordinate a WAL reader or create a rollback journal
    through /dev/fd/N (SQLITE_CANTOPEN), and reports that descriptor path back
    literally. As DashboardStore and the Darwin Store writer do, open the
    admitted, alias-canonicalized pathname through _connect_verified_sqlite,
    which proves SQLite opened the admitted inode. Returns the connection and
    that canonical pathname, which _validate_connection_path must then see.
    """

    if directory_descriptor is None:
        _raise_path_error(prefix, "DESCRIPTOR_PATH_UNAVAILABLE")
    canonical = _resolve_top_level_system_alias(path)
    connection = _connect_verified_sqlite(
        f"{canonical.as_uri()}?{parameters}",
        canonical,
        descriptor,
        directory_descriptor,
        prefix,
        **kwargs,
    )
    return connection, canonical


# Serializes in-process opens of admitted database files. While held, the only
# new descriptor to an admitted inode can be the one SQLite itself opened, so
# _connect_verified_sqlite cannot be satisfied by another thread's open.
_DATABASE_OPEN_LOCK = RLock()


def _open_regular_file_identities() -> dict[int, tuple[int, int]] | None:
    """Map this process's open regular-file descriptors to (st_dev, st_ino)."""

    for alias in ("/dev/fd", "/proc/self/fd"):
        try:
            names = os.listdir(alias)
            break
        except OSError:
            continue
    else:
        return None
    identities: dict[int, tuple[int, int]] = {}
    for name in names:
        try:
            descriptor = int(name)
            info = os.fstat(descriptor)
        except (ValueError, OSError):
            continue
        if stat.S_ISREG(info.st_mode):
            identities[descriptor] = (info.st_dev, info.st_ino)
    return identities


def _ancestor_generations(directory: Path) -> tuple[tuple[int, ...], ...] | None:
    generations = []
    for ancestor in directory.parents:
        try:
            info = os.lstat(ancestor)
        except OSError:
            return None
        generations.append(
            (info.st_dev, info.st_ino, info.st_mtime_ns, info.st_ctime_ns)
        )
    return tuple(generations)


def _sidecar_identities(
    path: Path, directory_descriptor: int
) -> set[tuple[int, int]]:
    identities = set()
    for suffix in _SQLITE_SIDECAR_SUFFIXES:
        try:
            info = os.stat(
                path.name + suffix,
                dir_fd=directory_descriptor,
                follow_symlinks=False,
            )
        except OSError:
            continue
        identities.add((info.st_dev, info.st_ino))
    return identities


def _connect_verified_sqlite(
    uri: str,
    path: Path,
    descriptor: int,
    directory_descriptor: int,
    prefix: str,
    **kwargs: Any,
) -> sqlite3.Connection:
    """Connect by pathname, then prove SQLite opened the admitted inode.

    A pathname that matched the admitted descriptor before ``sqlite3.connect``
    can name another file while SQLite resolves it (for example, a same-owner
    ancestor-directory swap that is restored afterwards). PRAGMA database_list
    and descriptor checks only see pathnames and our own descriptor, so
    instead require a descriptor that SQLite newly opened to share the
    admitted file's identity.

    SQLite reuses a main-database descriptor it deferred closing while another
    connection in this process held locks on that inode (always the case in
    WAL mode while one stays open), so no new descriptor appears. A reused
    descriptor can only name a file this process already holds open, and
    redirecting the pathname to it needs an entry change in the admitted
    directory or an ancestor, which updates that directory's generation.
    A reused descriptor therefore requires both the admitted directory and
    its ancestors to have unchanged generations, after proving that the
    pathname resolves through the admitted directory to the admitted file.
    Other threads' concurrent opens of this database's own sidecars are set
    aside on the same basis; any other unattributed open refuses.

    That reused-descriptor refusal cannot tell a swap from unrelated activity:
    any file opened elsewhere in the process, or any entry created in an
    ancestor such as /tmp or $HOME, during the connect looks the same. Its
    connection is therefore closed unused and the whole verified connect is
    repeated, up to _VERIFIED_CONNECT_ATTEMPTS times in total. This is safe:
    a connection is returned only from an attempt that passed every check on
    its own (fresh baseline, pre-connect pathname proof, post-connect
    comparison), exactly as when only one attempt was made, and a refused
    attempt's connection runs no statement. Transient activity passes on a
    later attempt; a swap or change present on every attempt still refuses.
    Every other refusal is definitive and is not retried.
    """

    if os.name != "posix":
        # No descriptor enumeration or pathname anchor exists here; Windows
        # replacement resistance is the separate private-directory/NTFS ACL
        # control (docs/storage-failure-policy.md).
        return sqlite3.connect(uri, uri=True, **kwargs)
    with _DATABASE_OPEN_LOCK:
        for _ in range(_VERIFIED_CONNECT_ATTEMPTS):
            connection = _connect_verified_sqlite_attempt(
                uri, path, descriptor, directory_descriptor, prefix, **kwargs
            )
            if connection is not None:
                return connection
        _raise_path_error(prefix, "DATABASE_CHANGED")


def _connect_verified_sqlite_attempt(
    uri: str,
    path: Path,
    descriptor: int,
    directory_descriptor: int,
    prefix: str,
    **kwargs: Any,
) -> sqlite3.Connection | None:
    """Make one verified connect; ``None`` means an unproven descriptor reuse.

    The caller holds _DATABASE_OPEN_LOCK. On ``None`` the connection has
    already been closed without running any statement.
    """

    before = _open_regular_file_identities()
    ancestors = _ancestor_generations(path.parent)
    directory_generation = _directory_generation(directory_descriptor)
    if before is None:
        _raise_path_error(prefix, "DESCRIPTOR_PATH_UNAVAILABLE")
    if ancestors is None:
        _raise_path_error(prefix, "DIRECTORY_CHANGED")
    # A swap before the baseline would leave both samples equal; prove the
    # pathname still names the admitted file, through the admitted
    # directory, once the baseline is held.
    if not (
        _path_matches_descriptor(path, descriptor)
        and _path_matches_descriptor(path.parent, directory_descriptor)
    ):
        _raise_path_error(prefix, "DATABASE_CHANGED")
    try:
        connection = sqlite3.connect(uri, uri=True, **kwargs)
    except sqlite3.Error as exc:
        # SQLite reopens by pathname, so an ancestor swapped away during its
        # resolution surfaces as "unable to open database file". Classify it:
        # a changed pathname or generation is a substitution, anything else
        # is an open failure of the admitted file.
        changed = (
            _ancestor_generations(path.parent) != ancestors
            or _directory_generation(directory_descriptor) != directory_generation
            or not _path_matches_descriptor(path, descriptor)
        )
        _raise_path_error(
            prefix, "DATABASE_CHANGED" if changed else "OPEN_FAILED", exc
        )
    try:
        # Any later sample still covers SQLite's path resolution (a rename
        # cannot restore the generations it changed); sampling first keeps
        # the window that unrelated ancestor activity can hit short.
        directory_after = _directory_generation(directory_descriptor)
        ancestors_after = _ancestor_generations(path.parent)
        after = _open_regular_file_identities()
        if after is None:
            _raise_path_error(prefix, "DESCRIPTOR_PATH_UNAVAILABLE")
        info = os.fstat(descriptor)
        admitted = (info.st_dev, info.st_ino)
        opened = {
            identity
            for candidate, identity in after.items()
            if before.get(candidate) != identity
        }
        unattributed = opened - _sidecar_identities(path, directory_descriptor)
        reused_unproven = admitted not in opened and bool(
            unattributed
            or ancestors_after != ancestors
            or directory_after != directory_generation
        )
    except BaseException:
        try:
            connection.close()
        except sqlite3.Error:
            pass
        raise
    if reused_unproven:
        try:
            connection.close()
        except sqlite3.Error:
            pass
        return None
    return connection


def _enable_wal_journal(connection: sqlite3.Connection, *, timeout: float) -> None:
    """Switch to WAL, waiting out a concurrent first-time switch or creation.

    Changing a rollback-journal database into WAL needs an exclusive lock.
    While another connection holds a RESERVED lock (for example another
    opener's schema transaction on a newly created database), SQLite returns
    SQLITE_BUSY at once without consulting the busy handler. Retry only that
    busy result, for the same bound as the connection's busy timeout; the
    switch is idempotent and every other error propagates unchanged.
    """

    deadline = monotonic() + timeout
    while True:
        try:
            connection.execute("PRAGMA journal_mode=WAL")
            return
        except sqlite3.OperationalError as exc:
            code = getattr(exc, "sqlite_errorcode", None)
            if code is None or code & 0xFF != sqlite3.SQLITE_BUSY:
                raise
            if monotonic() >= deadline:
                raise
        sleep(0.005)


def _path_matches_descriptor(path: Path, descriptor: int) -> bool:
    try:
        return os.path.samestat(
            path.stat(follow_symlinks=False), os.fstat(descriptor)
        )
    except OSError:
        return False


def _directory_generation(descriptor: int | None) -> tuple[int, ...] | None:
    if descriptor is None:
        return None
    info = os.fstat(descriptor)
    return (
        info.st_dev,
        info.st_ino,
        info.st_nlink,
        info.st_size,
        info.st_mtime_ns,
        info.st_ctime_ns,
    )


def _validate_connection_path(
    connection: sqlite3.Connection,
    expected: Path,
    prefix: str,
    *,
    anchor: Path | None = None,
) -> None:
    """Require SQLite to derive journals beside the already-verified path.

    SQLite's own report of where it opened the database (via ``PRAGMA
    database_list``) is not consistent across platforms when the connection
    was made through a descriptor-anchored path (``_anchored_database_path``,
    e.g. ``/proc/self/fd/N`` or ``/dev/fd/N``): some platforms resolve it to
    the real filesystem path, others (observed on macOS) report that same
    descriptor path back literally. ``anchor``, when given, is that exact
    descriptor path we ourselves constructed and already verified was bound
    to our own already-open, already-validated file descriptor before
    calling ``sqlite3.connect`` -- so a report matching it is exactly as
    strong a guarantee as one matching ``expected``, not a weaker one.
    """

    try:
        rows = connection.execute("PRAGMA database_list").fetchall()
    except sqlite3.Error as exc:
        _raise_path_error(prefix, "DATABASE_CHANGED", exc)
    if len(rows) != 1:
        _raise_path_error(prefix, "DATABASE_CHANGED")
    sequence, name, filename = rows[0][:3]
    if int(sequence) != 0 or str(name) != "main" or not filename:
        _raise_path_error(prefix, "DATABASE_CHANGED")
    actual = os.path.normcase(os.fspath(_absolute_database_path(str(filename), prefix)))
    if actual == os.path.normcase(os.fspath(expected)):
        return
    if anchor is not None and actual == os.path.normcase(os.fspath(anchor)):
        return
    _raise_path_error(prefix, "DATABASE_CHANGED")


def _open_regular_file(path: Path, flags: int, mode: int | None = None) -> int:
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = (
        os.open(path, flags, mode) if mode is not None else os.open(path, flags)
    )
    if not stat.S_ISREG(os.fstat(descriptor).st_mode):
        os.close(descriptor)
        raise StorageSchemaError("STORAGE_MIGRATION:SYMLINK_REFUSED")
    return descriptor


# On POSIX, closing ANY descriptor a process holds for a file releases ALL of
# that process's fcntl (POSIX advisory) locks on the file, including those a
# live SQLite connection in the same process holds: its SHARED lock on the
# database and its -shm dead-man-switch and read-mark locks. Another process
# then believes nobody uses the WAL index and may reinitialise or truncate
# -shm under the live connection (seen as SIGBUS). Linux skips that release
# for O_PATH descriptors, and fstat works on them, so the descriptors used
# here only for identity/type/link/owner/mode/size checks, or as the
# /proc/self/fd anchor SQLite opens, are O_PATH there. Without O_PATH (not
# Linux), the readable/writable open is kept and closing it still carries
# the POSIX hazard while a connection to the same file is open in-process.
# O_PATH descriptors need a usable descriptor alias for permission checks
# and mode changes. Linux refuses inspection if neither alias is usable;
# falling back to an ordinary descriptor would bring back the lock hazard.
_LOCK_PRESERVING_OPEN = sys.platform.startswith("linux") and hasattr(os, "O_PATH")


def _lock_preserving_open() -> bool:
    return _LOCK_PRESERVING_OPEN


def _identity_descriptor_path(descriptor: int) -> str:
    """Find an alias that still names the held inode, or refuse inspection."""
    expected = os.fstat(descriptor)
    for directory in ("/proc/self/fd", "/dev/fd"):
        candidate = f"{directory}/{descriptor}"
        try:
            if os.path.samestat(expected, os.stat(candidate)):
                return candidate
        except OSError:
            continue
    raise OSError(errno.ENOTSUP, "lock-preserving descriptor path unavailable")


def _open_for_identity(target: str | Path, flags: int, **kwargs: Any) -> int:
    """Open ``target`` as ``os.open(target, flags)`` would, keeping locks.

    ``flags`` is the no-follow readable/writable open this replaces. Where
    O_PATH is available the descriptor is an O_PATH one, which cannot release
    this process's SQLite locks when closed; it fails with the errno that open
    would have raised (ELOOP for a symlink, ENXIO for a socket, EISDIR for a
    directory opened for writing, EACCES without read/write permission), so
    callers keep their error codes. Use it only for fstat checks and as a
    descriptor alias: it supports no I/O, fchmod or locking. On Linux an
    unavailable alias is a refusal, never an ordinary-descriptor fallback.
    """

    if not _lock_preserving_open():
        return os.open(target, flags, **kwargs)
    descriptor = os.open(target, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, **kwargs)
    try:
        _refuse_as_open_would(
            os.fstat(descriptor).st_mode,
            flags,
            target,
            lambda access: os.access(
                _identity_descriptor_path(descriptor),
                access,
                effective_ids=os.access in os.supports_effective_ids,
            ),
        )
    except BaseException:
        os.close(descriptor)
        raise
    return descriptor


def _refuse_as_open_would(
    mode: int, flags: int, target: str | Path, accessible: Any
) -> None:
    """Raise the OSError a no-follow ``os.open(target, flags)`` would raise.

    ``accessible(access)`` reports whether the caller may open the inspected
    inode with ``access``; it is consulted only for a non-symlink, non-socket.
    """

    access = {
        os.O_RDONLY: os.R_OK,
        os.O_WRONLY: os.W_OK,
    }.get(flags & os.O_ACCMODE, os.R_OK | os.W_OK)
    failure = None
    if stat.S_ISLNK(mode):
        failure = errno.ELOOP
    elif stat.S_ISSOCK(mode):
        failure = errno.ENXIO
    elif access & os.W_OK and stat.S_ISDIR(mode):
        failure = errno.EISDIR
    elif not accessible(access):
        failure = errno.EACCES
    if failure is not None:
        raise OSError(failure, os.strerror(failure), os.fspath(target))


def _stat_for_identity(
    target: str | Path, flags: int, **kwargs: Any
) -> os.stat_result:
    """Inspect ``target`` as _open_for_identity would, holding no descriptor.

    For use where no lock-preserving descriptor exists (no O_PATH, as on
    Darwin) while this process may have a live SQLite connection to the file:
    closing *any* descriptor for an inode releases all of the process's fcntl
    locks on it, so even a read-only open of -shm would drop that connection's
    dead-man-switch lock. It refuses with the errno the replaced open would
    have raised, so callers keep their error codes. A name that changed
    during the inspection raises EAGAIN.
    """

    info = os.stat(target, follow_symlinks=False, **kwargs)
    _refuse_as_open_would(
        info.st_mode,
        flags,
        target,
        lambda access: os.access(
            target,
            access,
            effective_ids=os.access in os.supports_effective_ids,
            # The symlink case is refused above; no-follow where supported
            # also covers a name swapped to a symlink after the stat.
            follow_symlinks=os.access not in os.supports_follow_symlinks,
            **kwargs,
        ),
    )
    # The access check resolved the name again. Like an unlinked descriptor,
    # a name that changed in between describes no single file: report it so
    # the caller looks the name up again rather than mix two inodes.
    current = os.stat(target, follow_symlinks=False, **kwargs)
    if not os.path.samestat(info, current):
        raise OSError(errno.EAGAIN, "changed during inspection", os.fspath(target))
    return current


def _reopen_for_identity(descriptor: int) -> int:
    """Swap a just-created file's descriptor for a lock-preserving one.

    Called only for a file this process created with O_EXCL under
    _DATABASE_OPEN_LOCK, before any connection opened it, so closing the
    original descriptor cannot release a lock anyone holds.
    """

    if not _lock_preserving_open():
        return descriptor
    try:
        reopened = os.open(
            _identity_descriptor_path(descriptor), os.O_PATH | os.O_CLOEXEC
        )
    except OSError:
        # No connection has opened this newly created inode yet. Close it now
        # and refuse, rather than retain a handle whose later close could
        # release another connection's locks. Keep the file for inspection.
        os.close(descriptor)
        raise
    os.close(descriptor)
    return reopened


def _restore_private_mode(descriptor: int) -> None:
    """Set PRIVATE_DATABASE_MODE without opening (and later closing) the file.

    fchmod fails on an O_PATH descriptor, so change the mode through its
    verified descriptor alias, which names exactly that inode. A mode that is
    already private is left alone (SQLite gives -wal/-shm/-journal the
    database's own permission bits, so they normally already are).
    """

    if stat.S_IMODE(os.fstat(descriptor).st_mode) == PRIVATE_DATABASE_MODE:
        return
    try:
        os.fchmod(descriptor, PRIVATE_DATABASE_MODE)
    except OSError as exc:
        # An O_PATH descriptor refuses fchmod with EBADF; change its inode
        # through a freshly verified alias.
        if exc.errno != errno.EBADF or not _LOCK_PRESERVING_OPEN:
            raise
        os.chmod(_identity_descriptor_path(descriptor), PRIVATE_DATABASE_MODE)


def _restore_private_mode_by_name(
    info: os.stat_result, target: str | Path, prefix: str, **kwargs: Any
) -> None:
    """Make the inode ``info`` describes private without opening it.

    The descriptor-free counterpart of _restore_private_mode, for platforms
    without O_PATH. The no-follow chmod acts on whatever the name holds now,
    so the result is checked against ``info``: a name swapped in between is
    refused rather than admitted on the earlier inode's validation.
    """

    if stat.S_IMODE(info.st_mode) == PRIVATE_DATABASE_MODE:
        return
    try:
        os.chmod(target, PRIVATE_DATABASE_MODE, follow_symlinks=False, **kwargs)
        changed = os.stat(target, follow_symlinks=False, **kwargs)
    except (NotImplementedError, OSError) as exc:
        _raise_path_error(prefix, "UNSAFE_SIDECAR", exc)
    if not os.path.samestat(info, changed) or (
        stat.S_IMODE(changed.st_mode) != PRIVATE_DATABASE_MODE
    ):
        _raise_path_error(prefix, "UNSAFE_SIDECAR")


def _absolute_database_path(
    path: str | Path, prefix: str = "STORAGE_PATH"
) -> Path:
    """Return an absolute lexical path without following a filesystem link."""

    raw = Path(path)
    if ".." in raw.parts:
        _raise_path_error(prefix, "AMBIGUOUS_PATH")
    return Path(os.path.abspath(os.fspath(raw)))


def _raise_path_error(
    prefix: str, code: str, cause: BaseException | None = None
) -> None:
    error = StorageSchemaError(f"{prefix}:{code}")
    if cause is None:
        raise error
    raise error from cause


def _validate_private_directory_stat(info: os.stat_result, prefix: str) -> None:
    if not stat.S_ISDIR(info.st_mode):
        _raise_path_error(prefix, "UNSAFE_DIRECTORY")
    if os.name == "posix":
        mode = stat.S_IMODE(info.st_mode)
        if (
            info.st_uid != os.geteuid()
            or mode & 0o077
            or mode & stat.S_IRWXU != stat.S_IRWXU
        ):
            _raise_path_error(prefix, "UNSAFE_DIRECTORY")


def _validate_ancestor_directory_stat(
    info: os.stat_result, prefix: str
) -> None:
    """Reject ancestors whose entries an untrusted local user can rename."""

    if not stat.S_ISDIR(info.st_mode):
        _raise_path_error(prefix, "UNSAFE_ANCESTOR")
    if os.name != "posix":
        return
    mode = stat.S_IMODE(info.st_mode)
    if info.st_uid not in (0, os.geteuid()):
        _raise_path_error(prefix, "UNSAFE_ANCESTOR")
    if mode & (stat.S_IWGRP | stat.S_IWOTH) and not mode & stat.S_ISVTX:
        _raise_path_error(prefix, "UNSAFE_ANCESTOR")


def _resolve_top_level_system_alias(path: Path) -> Path:
    """Rewrite a fixed, root-owned top-level OS compatibility symlink.

    Some platforms -- notably macOS -- mount a small, fixed set of
    top-level directories (``/etc``, ``/tmp``, ``/var``) as symlinks into
    ``/private`` for historical BSD compatibility. Those links are owned by
    root, are not writable by any unprivileged user, and cannot be
    repointed by an attacker or by MEGALODON's own operator: they are a
    fixed OS naming alias, not a path any untrusted party controls.

    This rewrite only ever fires for exactly one of those three names as
    the immediate child of the filesystem root, and only when it verifiably
    resolves to exactly ``/private/<name>``. Every other symlink anywhere
    else in the path -- including one of these same names appearing deeper
    in the path, or planted by the current user -- is left untouched and
    still refused by the strict, no-symlink admission walk unchanged. It is
    also used to canonicalize ``self.path`` at construction time, so a
    lexical comparison against SQLite's own (fully realpath'd) reporting of
    the database file's location does not spuriously diverge over this same
    fixed alias.
    """

    parts = path.parts
    if len(parts) < 2 or parts[1] not in TOP_LEVEL_SYSTEM_ALIASES:
        return path
    alias = f"/{parts[1]}"
    if os.path.realpath(alias) != f"/private/{parts[1]}":
        return path
    return Path("/private", parts[1], *parts[2:])


def _open_private_directory(
    path: Path, *, create: bool, prefix: str
) -> int | None:
    """Open an owner-private directory without following POSIX path components."""

    if os.name != "posix":
        try:
            if create:
                path.mkdir(mode=PRIVATE_DIRECTORY_MODE, parents=True, exist_ok=True)
            info = path.lstat()
        except FileNotFoundError as exc:
            _raise_path_error(prefix, "NO_DIRECTORY", exc)
        except OSError as exc:
            _raise_path_error(prefix, "UNSAFE_DIRECTORY", exc)
        _validate_private_directory_stat(info, prefix)
        return None

    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    descriptor: int | None = None
    try:
        descriptor = os.open("/", flags)
        components = _resolve_top_level_system_alias(path).parts[1:]
        if components:
            _validate_ancestor_directory_stat(os.fstat(descriptor), prefix)
        for index, component in enumerate(components):
            try:
                next_descriptor = os.open(component, flags, dir_fd=descriptor)
            except FileNotFoundError:
                if not create:
                    _raise_path_error(prefix, "NO_DIRECTORY")
                try:
                    os.mkdir(component, PRIVATE_DIRECTORY_MODE, dir_fd=descriptor)
                except FileExistsError:
                    # A concurrent opener created it first. Whatever now has
                    # this name gets exactly the treatment an entry found on
                    # the first lookup gets: the no-follow directory open
                    # below refuses a symlink or non-directory, and the
                    # ownership/mode validation that follows still applies.
                    pass
                next_descriptor = os.open(component, flags, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = next_descriptor
            if index == len(components) - 1:
                _validate_private_directory_stat(os.fstat(descriptor), prefix)
            else:
                _validate_ancestor_directory_stat(os.fstat(descriptor), prefix)
        if not components:
            _validate_private_directory_stat(os.fstat(descriptor), prefix)
        return descriptor
    except StorageSchemaError:
        if descriptor is not None:
            os.close(descriptor)
        raise
    except OSError as exc:
        if descriptor is not None:
            os.close(descriptor)
        _raise_path_error(prefix, "UNSAFE_DIRECTORY", exc)


def _validate_private_database_stat(
    info: os.stat_result, *, writable: bool, prefix: str
) -> None:
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        _raise_path_error(prefix, "UNSAFE_DATABASE")
    if os.name == "posix":
        if info.st_uid != os.geteuid():
            _raise_path_error(prefix, "UNSAFE_DATABASE")
        if not writable and stat.S_IMODE(info.st_mode) != PRIVATE_DATABASE_MODE:
            _raise_path_error(prefix, "UNSAFE_DATABASE")


def _open_private_database(
    path: Path,
    directory_descriptor: int | None,
    *,
    writable: bool,
    create: bool,
    prefix: str,
    normalize_writable_mode: bool = True,
    identity_only: bool = True,
) -> tuple[int, bool]:
    """Open and validate an admitted database file.

    With ``identity_only`` (the default) the descriptor serves only fstat
    checks and the /proc/self/fd path SQLite opens, so where supported it is
    an O_PATH descriptor whose close cannot release SQLite's locks held by
    this or another connection in the process. Pass False for a descriptor
    that must support reads or fcntl locking.
    """

    open_file = _open_for_identity if identity_only else os.open
    flags = (os.O_RDWR if writable else os.O_RDONLY) | getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_NONBLOCK", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    target: str | Path = path.name if directory_descriptor is not None else path
    kwargs = {"dir_fd": directory_descriptor} if directory_descriptor is not None else {}
    descriptor: int | None = None
    created = False
    try:
        if os.name != "posix" and path.is_symlink():
            _raise_path_error(prefix, "SYMLINK_REFUSED")
        with _DATABASE_OPEN_LOCK:
            try:
                descriptor = open_file(target, flags, **kwargs)
            except FileNotFoundError:
                if not create:
                    _raise_path_error(prefix, "NO_DATABASE")
                try:
                    descriptor = os.open(
                        target,
                        flags | os.O_CREAT | os.O_EXCL,
                        PRIVATE_DATABASE_MODE,
                        **kwargs,
                    )
                    created = True
                    if identity_only:
                        created_descriptor, descriptor = descriptor, None
                        descriptor = _reopen_for_identity(created_descriptor)
                except FileExistsError:
                    # Another process created it between the two opens. Open
                    # what is there with the same no-follow flags as an
                    # existing database; the regular-file, link-count, owner
                    # and mode validation below still applies, and it is not
                    # ours to discard on a later failure (created stays False).
                    descriptor = open_file(target, flags, **kwargs)
        info = os.fstat(descriptor)
        _validate_private_database_stat(info, writable=writable, prefix=prefix)
        if writable and os.name == "posix":
            if normalize_writable_mode:
                if identity_only:
                    _restore_private_mode(descriptor)
                else:
                    os.fchmod(descriptor, PRIVATE_DATABASE_MODE)
            _validate_private_database_stat(
                os.fstat(descriptor), writable=False, prefix=prefix
            )
        return descriptor, created
    except StorageSchemaError:
        if descriptor is not None:
            os.close(descriptor)
        raise
    except OSError as exc:
        if descriptor is not None:
            os.close(descriptor)
        code = (
            "SYMLINK_REFUSED"
            if getattr(exc, "errno", None) == errno.ELOOP
            else "OPEN_FAILED"
        )
        _raise_path_error(prefix, code, exc)


def _validate_sqlite_sidecars(
    path: Path,
    directory_descriptor: int | None,
    *,
    writable: bool,
    prefix: str,
) -> frozenset[str]:
    """Reject unsafe pre-existing SQLite coordination files.

    Also runs while this process has a live connection to ``path``, so each
    sidecar is opened with _open_for_identity, or without O_PATH inspected by
    _stat_for_identity: closing a readable or writable descriptor for -shm
    would release that connection's locks.
    """

    present: set[str] = set()
    for suffix in _SQLITE_SIDECAR_SUFFIXES:
        sidecar = path.with_name(path.name + suffix)
        flags = (os.O_RDWR if writable else os.O_RDONLY) | getattr(os, "O_CLOEXEC", 0)
        flags |= getattr(os, "O_NONBLOCK", 0)
        flags |= getattr(os, "O_NOFOLLOW", 0)
        target: str | Path = (
            sidecar.name if directory_descriptor is not None else sidecar
        )
        kwargs = (
            {"dir_fd": directory_descriptor}
            if directory_descriptor is not None
            else {}
        )
        # A sidecar its owner (another connection committing, checkpointing or
        # closing) unlinks between the open and the fstat leaves a descriptor
        # with no links. That describes only the old file: the name may already
        # hold a replacement, so it is looked up again, a bounded number of
        # times, and whatever it holds then is validated as usual.
        for _attempt in range(_SIDECAR_LOOKUP_ATTEMPTS):
            descriptor: int | None = None
            if os.name == "posix" and not _lock_preserving_open():
                # Without O_PATH, closing a descriptor for -shm would release
                # this process's SQLite locks on it: inspect by no-follow stat.
                try:
                    info = _stat_for_identity(target, flags, **kwargs)
                except FileNotFoundError:
                    break
                except OSError as exc:
                    if exc.errno == errno.EAGAIN:
                        continue
                    code = (
                        "SYMLINK_REFUSED"
                        if getattr(exc, "errno", None) == errno.ELOOP
                        else "UNSAFE_SIDECAR"
                    )
                    _raise_path_error(prefix, code, exc)
                present.add(suffix)
                _validate_private_database_stat(
                    info, writable=writable, prefix=prefix
                )
                if writable:
                    _restore_private_mode_by_name(info, target, prefix, **kwargs)
                break
            try:
                if os.name != "posix" and sidecar.is_symlink():
                    _raise_path_error(prefix, "SYMLINK_REFUSED")
                descriptor = _open_for_identity(target, flags, **kwargs)
            except FileNotFoundError:
                break
            except OSError as exc:
                code = (
                    "SYMLINK_REFUSED"
                    if getattr(exc, "errno", None) == errno.ELOOP
                    else "UNSAFE_SIDECAR"
                )
                _raise_path_error(prefix, code, exc)
            try:
                info = os.fstat(descriptor)
                if info.st_nlink == 0 and stat.S_ISREG(info.st_mode):
                    continue
                present.add(suffix)
                _validate_private_database_stat(
                    info, writable=writable, prefix=prefix
                )
                if writable and os.name == "posix":
                    _restore_private_mode(descriptor)
                break
            finally:
                os.close(descriptor)
        else:
            # The name never settled on a linked file or on absence.
            _raise_path_error(prefix, "UNSAFE_DATABASE")
    return frozenset(present)


def _validate_migration_directory(path: Path) -> None:
    parent = path.parent
    try:
        parent_stat = parent.lstat()
    except OSError as exc:
        raise StorageSchemaError("STORAGE_MIGRATION:UNSAFE_DIRECTORY") from exc
    _validate_private_directory_stat(parent_stat, "STORAGE_MIGRATION")


def _schema_contract(version: int):
    if version in (0, 1):
        return (
            _TABLE_COLUMNS_V1,
            _INDEX_COLUMNS_V1,
            _FOREIGN_KEYS_V1,
            _UNIQUE_INDEXES_V1,
            SCHEMA_V1_STATEMENTS,
        )
    if version == 2:
        return (
            _TABLE_COLUMNS_V2,
            _INDEX_COLUMNS_V2,
            _FOREIGN_KEYS_V2,
            _UNIQUE_INDEXES_V2,
            (*SCHEMA_V1_STATEMENTS, *SCHEMA_V2_STATEMENTS),
        )
    if version == SCHEMA_VERSION:
        return (
            _TABLE_COLUMNS_V3,
            _INDEX_COLUMNS_V3,
            _FOREIGN_KEYS_V3,
            _UNIQUE_INDEXES_V3,
            (*SCHEMA_V1_STATEMENTS, *SCHEMA_V3_STATEMENTS),
        )
    raise StorageSchemaError("STORAGE_SCHEMA:UNSUPPORTED_VERSION")


def migrate_database(path: str | Path) -> dict[str, object]:
    """Explicitly migrate an exact v1/v2 database after a verified backup."""

    require_effects_allowed()
    source_path = _absolute_database_path(path, "STORAGE_MIGRATION")
    if source_path.is_symlink():
        raise StorageSchemaError("STORAGE_MIGRATION:SYMLINK_REFUSED")
    if not source_path.is_file():
        raise StorageSchemaError("STORAGE_MIGRATION:NO_DATABASE")
    _validate_migration_directory(source_path)
    try:
        _validate_private_database_stat(
            source_path.stat(follow_symlinks=False),
            writable=False,
            prefix="STORAGE_MIGRATION",
        )
        _validate_sqlite_sidecars(
            source_path,
            None,
            writable=False,
            prefix="STORAGE_MIGRATION",
        )
    except StorageSchemaError:
        raise
    except OSError as exc:
        raise StorageSchemaError("STORAGE_MIGRATION:UNSAFE_DATABASE") from exc

    backup_path = source_path.with_name(source_path.name + MIGRATION_BACKUP_SUFFIX)
    source_descriptor: int | None = None
    backup_descriptor: int | None = None
    directory_descriptor: int | None = None
    source: sqlite3.Connection | None = None
    backup: sqlite3.Connection | None = None
    backup_attempted = False

    def connect_admitted(
        descriptor: int, admitted: Path, changed: str, failed: str, **kwargs: Any
    ) -> sqlite3.Connection:
        """Connect SQLite to an admitted, already-open migration file.

        Linux passes the descriptor path. Darwin SQLite cannot coordinate WAL
        or create a rollback journal through /dev/fd/N, so it opens the
        canonical pathname and proves SQLite opened the admitted inode; a
        refusal keeps this function's fixed, detail-free error codes.
        """

        if sys.platform != "darwin":
            return sqlite3.connect(
                _descriptor_database_path(descriptor, admitted), **kwargs
            )
        try:
            connection, _ = _connect_darwin_admitted_sqlite(
                admitted,
                descriptor,
                directory_descriptor,
                "mode=rw",
                "STORAGE_MIGRATION",
                **kwargs,
            )
        except StorageSchemaError as exc:
            code = changed if str(exc).endswith("_CHANGED") else failed
            raise StorageSchemaError(f"STORAGE_MIGRATION:{code}") from exc
        return connection
    backup_created = False
    migration_started = False

    def discard_unverified_backup() -> None:
        nonlocal backup, backup_descriptor
        if backup is not None:
            try:
                backup.close()
            except sqlite3.Error:
                pass
            backup = None
        matches_created_file = (
            backup_descriptor is not None
            and _path_matches_descriptor(backup_path, backup_descriptor)
        )
        if backup_descriptor is not None:
            try:
                os.close(backup_descriptor)
            except OSError:
                matches_created_file = False
            backup_descriptor = None
        if matches_created_file:
            try:
                backup_path.unlink(missing_ok=True)
            except OSError:
                pass

    try:
        try:
            if sys.platform == "darwin":
                # The verified Darwin connect proves the pathname resolves
                # through this descriptor of the already-validated directory.
                directory_descriptor = os.open(
                    source_path.parent,
                    os.O_RDONLY
                    | getattr(os, "O_DIRECTORY", 0)
                    | getattr(os, "O_NOFOLLOW", 0)
                    | getattr(os, "O_CLOEXEC", 0),
                )
                _validate_private_directory_stat(
                    os.fstat(directory_descriptor), "STORAGE_MIGRATION"
                )
            source_descriptor = _open_regular_file(source_path, os.O_RDWR)
            source = connect_admitted(
                source_descriptor,
                source_path,
                "SOURCE_CHANGED",
                "SOURCE_OPEN_FAILED",
                timeout=10,
            )
        except (OSError, sqlite3.Error) as exc:
            raise StorageSchemaError(
                "STORAGE_MIGRATION:SOURCE_OPEN_FAILED"
            ) from exc
        if not _path_matches_descriptor(source_path, source_descriptor):
            raise StorageSchemaError("STORAGE_MIGRATION:SOURCE_CHANGED")
        source.execute("PRAGMA foreign_keys=ON")
        version = int(source.execute("PRAGMA user_version").fetchone()[0])
        if version == SCHEMA_VERSION:
            _validate_schema(source, *_schema_contract(version))
            return {
                "status": "already_current",
                "from_version": SCHEMA_VERSION,
                "to_version": SCHEMA_VERSION,
                "backup": None,
            }
        if version > SCHEMA_VERSION:
            raise StorageSchemaError("STORAGE_SCHEMA:FUTURE_VERSION")
        if version not in (0, 1, 2):
            raise StorageSchemaError("STORAGE_SCHEMA:UNSUPPORTED_VERSION")
        _validate_schema(source, *_schema_contract(version))
        if os.path.lexists(backup_path):
            raise StorageSchemaError("STORAGE_MIGRATION:BACKUP_EXISTS")

        data_version = int(source.execute("PRAGMA data_version").fetchone()[0])
        backup_attempted = True
        backup_descriptor = _open_regular_file(
            backup_path, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600
        )
        backup_created = True
        backup = connect_admitted(
            backup_descriptor, backup_path, "BACKUP_CHANGED", "BACKUP_FAILED"
        )
        source.backup(backup)
        backup.commit()
        if backup.execute("PRAGMA quick_check").fetchone()[0] != "ok":
            raise StorageSchemaError("STORAGE_MIGRATION:BACKUP_INVALID")
        if int(backup.execute("PRAGMA user_version").fetchone()[0]) != version:
            raise StorageSchemaError("STORAGE_MIGRATION:BACKUP_INVALID")
        _validate_schema(backup, *_schema_contract(version))
        if not _path_matches_descriptor(backup_path, backup_descriptor):
            raise StorageSchemaError("STORAGE_MIGRATION:BACKUP_CHANGED")
        backup.close()
        backup = None
        os.fsync(backup_descriptor)
        if os.name == "posix":
            descriptor = os.open(
                backup_path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
            )
            try:
                os.fsync(descriptor)
            finally:
                os.close(descriptor)

        source.execute("BEGIN EXCLUSIVE")
        if not _path_matches_descriptor(source_path, source_descriptor):
            source.rollback()
            raise StorageSchemaError("STORAGE_MIGRATION:SOURCE_CHANGED")
        if int(source.execute("PRAGMA data_version").fetchone()[0]) != data_version:
            source.rollback()
            raise StorageSchemaError("STORAGE_MIGRATION:SOURCE_CHANGED")
        if int(source.execute("PRAGMA user_version").fetchone()[0]) != version:
            source.rollback()
            raise StorageSchemaError("STORAGE_MIGRATION:SOURCE_CHANGED")
        try:
            _validate_schema(source, *_schema_contract(version))
        except StorageSchemaError as exc:
            source.rollback()
            raise StorageSchemaError("STORAGE_MIGRATION:SOURCE_CHANGED") from exc

        migration_started = True
        if version == 2:
            source.execute(
                "CREATE TEMP TABLE migration_ingestion_runs AS "
                "SELECT * FROM ingestion_runs"
            )
            source.execute(
                "CREATE TEMP TABLE migration_ingestion_run_events AS "
                "SELECT * FROM ingestion_run_events"
            )
            source.execute("DROP TABLE ingestion_run_events")
            source.execute("DROP TABLE ingestion_runs")
        for statement in SCHEMA_V3_STATEMENTS:
            source.execute(statement)
        if version == 2:
            source.execute(
                """
                INSERT INTO ingestion_runs (
                    id, started_at, finished_at, source, status,
                    processed_count, detection_count, action_count,
                    receipt_version, failure_code, termination_reason
                )
                SELECT
                    id,
                    started_at,
                    finished_at,
                    source,
                    status,
                    processed_count,
                    detection_count,
                    0,
                    2,
                    failure_code,
                    NULL
                FROM migration_ingestion_runs
                """
            )
            source.execute(
                """
                INSERT INTO ingestion_run_events (run_id, event_id)
                SELECT run_id, event_id FROM migration_ingestion_run_events
                """
            )
            source.execute("DROP TABLE migration_ingestion_run_events")
            source.execute("DROP TABLE migration_ingestion_runs")
        if source.execute("PRAGMA foreign_key_check").fetchone() is not None:
            raise StorageSchemaError("STORAGE_MIGRATION:INCOMPATIBLE_DATA")
        _validate_schema(
            source,
            _TABLE_COLUMNS_V3,
            _INDEX_COLUMNS_V3,
            _FOREIGN_KEYS_V3,
            _UNIQUE_INDEXES_V3,
            (*SCHEMA_V1_STATEMENTS, *SCHEMA_V3_STATEMENTS),
        )
        source.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
        source.commit()
        return {
            "status": "migrated",
            "from_version": version,
            "to_version": SCHEMA_VERSION,
            "backup": "created",
        }
    except StorageSchemaError:
        if source is not None and source.in_transaction:
            source.rollback()
        if backup_created and not migration_started:
            discard_unverified_backup()
        raise
    except (OSError, sqlite3.Error) as exc:
        if source is not None and source.in_transaction:
            source.rollback()
        if backup_created and not migration_started:
            discard_unverified_backup()
        code = (
            "STORAGE_MIGRATION:MIGRATION_FAILED"
            if migration_started
            else (
                "STORAGE_MIGRATION:BACKUP_FAILED"
                if backup_attempted
                else "STORAGE_MIGRATION:SOURCE_FAILED"
            )
        )
        raise StorageSchemaError(code) from exc
    finally:
        if backup is not None:
            backup.close()
        if source is not None:
            source.close()
        if backup_descriptor is not None:
            os.close(backup_descriptor)
        if source_descriptor is not None:
            os.close(source_descriptor)
        if directory_descriptor is not None:
            os.close(directory_descriptor)


class Store:
    def __init__(
        self,
        path: str | Path,
        *,
        create: bool = True,
        max_database_bytes: int = DEFAULT_MAX_DATABASE_BYTES,
    ):
        require_effects_allowed()
        if (
            isinstance(max_database_bytes, bool)
            or not isinstance(max_database_bytes, int)
            or not 1 <= max_database_bytes <= MAX_MAX_DATABASE_BYTES
        ):
            raise StorageCapacityError("STORAGE_CAPACITY:INVALID_LIMIT")
        self.max_database_bytes = max_database_bytes
        self.path = _resolve_top_level_system_alias(
            _absolute_database_path(path, "STORAGE_PATH")
        )
        self._lock = RLock()
        self._closed = False
        self._write_poisoned = False
        self._event_batch = False
        self._directory_descriptor: int | None = None
        self._database_descriptor: int | None = None
        database_created = False
        # Once any connection to a database this process created has opened,
        # another opener may already share it; it is then never discarded.
        database_shared = False
        connection: sqlite3.Connection | None = None
        try:
            self._directory_descriptor = _open_private_directory(
                self.path.parent, create=create, prefix="STORAGE_PATH"
            )
            self._database_descriptor, database_created = _open_private_database(
                self.path,
                self._directory_descriptor,
                writable=True,
                create=create,
                prefix="STORAGE_PATH",
            )
            sqlite_path, sqlite_anchor = _writable_sqlite_connection_path(
                self._database_descriptor, self.path, "STORAGE_PATH"
            )
            uri = f"{sqlite_path.as_uri()}?mode=rw&cache=private"
            # Another legitimate opener of this database (another process's
            # Store or HUD) creates and removes -journal/-wal/-shm entries in
            # the admitted directory, which is indistinguishable from an entry
            # swap by generation alone. A connection whose window saw such a
            # change is closed unused and the whole sequence -- sidecar
            # validation, a fresh generation baseline, connect and both path
            # proofs -- is repeated, with a short pause, until it passes or
            # _DIRECTORY_SETTLE_SECONDS elapse. Concurrent first opens can keep
            # the directory changing for several immediate attempts, so the
            # bound is time, not a count. The connection kept is always one
            # whose own window passed every check, so a retry accepts nothing
            # a single attempt would refuse; a change that persists for the
            # whole bound still refuses DIRECTORY_CHANGED.
            settle_deadline = monotonic() + _DIRECTORY_SETTLE_SECONDS
            pause = 0.005
            while True:
                _validate_sqlite_sidecars(
                    self.path,
                    self._directory_descriptor,
                    writable=True,
                    prefix="STORAGE_PATH",
                )
                opening_generation = _directory_generation(
                    self._directory_descriptor
                )
                connection = _connect_verified_sqlite(
                    uri,
                    self.path,
                    self._database_descriptor,
                    self._directory_descriptor,
                    "STORAGE_PATH",
                    timeout=10,
                    check_same_thread=False,
                )
                database_shared = True
                _validate_connection_path(
                    connection, self.path, "STORAGE_PATH", anchor=sqlite_anchor
                )
                self._assert_path_identity()
                if (
                    _directory_generation(self._directory_descriptor)
                    == opening_generation
                ):
                    break
                if monotonic() >= settle_deadline:
                    _raise_path_error("STORAGE_PATH", "DIRECTORY_CHANGED")
                connection.close()
                connection = None
                sleep(pause)
                pause = min(pause * 2, 0.1)
            connection.row_factory = sqlite3.Row
            self.connection = connection
            with self._lock:
                self.connection.execute("PRAGMA foreign_keys=ON")
                self._initialize_schema()
                _enable_wal_journal(self.connection, timeout=10)
                self.connection.execute("PRAGMA synchronous=FULL")
            self._assert_path_identity()
            _validate_sqlite_sidecars(
                self.path,
                self._directory_descriptor,
                writable=True,
                prefix="STORAGE_PATH",
            )
        except Exception:
            if connection is not None:
                try:
                    connection.close()
                except sqlite3.Error:
                    pass
            if database_created and connection is None and not database_shared:
                self._discard_created_database()
            self._close_descriptors()
            raise

    def _sidecar_size(self, suffix: str) -> int:
        sidecar = self.path.with_name(self.path.name + suffix)
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
        flags |= getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
        target: str | Path = (
            sidecar.name if self._directory_descriptor is not None else sidecar
        )
        kwargs = (
            {"dir_fd": self._directory_descriptor}
            if self._directory_descriptor is not None
            else {}
        )
        descriptor: int | None = None
        try:
            if os.name != "posix" and sidecar.is_symlink():
                raise StorageCapacityError("STORAGE_CAPACITY:UNSAFE_SIDECAR")
            if os.name == "posix" and not _lock_preserving_open():
                # Without O_PATH, closing a descriptor for -shm would release
                # this connection's locks on it: size it by no-follow stat.
                try:
                    info = _stat_for_identity(target, flags, **kwargs)
                except FileNotFoundError:
                    return 0
                except OSError as exc:
                    raise StorageCapacityError(
                        "STORAGE_CAPACITY:SIDECAR_UNREADABLE"
                    ) from exc
                try:
                    _validate_private_database_stat(
                        info, writable=True, prefix="STORAGE_CAPACITY"
                    )
                except StorageSchemaError as exc:
                    raise StorageCapacityError(
                        "STORAGE_CAPACITY:UNSAFE_SIDECAR"
                    ) from exc
                return int(info.st_size)
            try:
                # Runs before every write while self.connection is live; a
                # readable -shm descriptor would release its locks on close.
                descriptor = _open_for_identity(target, flags, **kwargs)
            except FileNotFoundError:
                return 0
            except OSError as exc:
                raise StorageCapacityError(
                    "STORAGE_CAPACITY:SIDECAR_UNREADABLE"
                ) from exc
            try:
                info = os.fstat(descriptor)
                try:
                    _validate_private_database_stat(
                        info, writable=True, prefix="STORAGE_CAPACITY"
                    )
                except StorageSchemaError as exc:
                    raise StorageCapacityError(
                        "STORAGE_CAPACITY:UNSAFE_SIDECAR"
                    ) from exc
                return int(info.st_size)
            except StorageCapacityError:
                raise
            except OSError as exc:
                raise StorageCapacityError(
                    "STORAGE_CAPACITY:SIDECAR_UNREADABLE"
                ) from exc
        finally:
            if descriptor is not None:
                try:
                    os.close(descriptor)
                except OSError:
                    pass

    def _observed_storage_bytes(self) -> int:
        try:
            self._assert_path_identity()
            if self._database_descriptor is None:
                raise StorageCapacityError("STORAGE_CAPACITY:IDENTITY_UNVERIFIED")
            total = int(os.fstat(self._database_descriptor).st_size)
            total += sum(
                self._sidecar_size(suffix) for suffix in _SQLITE_SIDECAR_SUFFIXES
            )
            return total
        except StorageCapacityError:
            raise
        except (OSError, StorageSchemaError) as exc:
            raise StorageCapacityError(
                "STORAGE_CAPACITY:IDENTITY_UNVERIFIED"
            ) from exc

    def _ensure_capacity(self) -> None:
        if (
            self._observed_storage_bytes() + CAPACITY_RESERVE_BYTES
            > self.max_database_bytes
        ):
            raise StorageCapacityError("STORAGE_CAPACITY:HIGH_WATER")

    def _assert_path_identity(self) -> None:
        if self._database_descriptor is None or not _path_matches_descriptor(
            self.path, self._database_descriptor
        ):
            _raise_path_error("STORAGE_PATH", "DATABASE_CHANGED")
        if self._directory_descriptor is not None and not _path_matches_descriptor(
            self.path.parent, self._directory_descriptor
        ):
            _raise_path_error("STORAGE_PATH", "DIRECTORY_CHANGED")
        _validate_private_database_stat(
            os.fstat(self._database_descriptor),
            writable=False,
            prefix="STORAGE_PATH",
        )
        if self._directory_descriptor is not None:
            _validate_private_directory_stat(
                os.fstat(self._directory_descriptor), "STORAGE_PATH"
            )

    def _close_descriptors(self) -> None:
        for attribute in ("_database_descriptor", "_directory_descriptor"):
            descriptor = getattr(self, attribute)
            if descriptor is not None:
                try:
                    os.close(descriptor)
                except OSError:
                    pass
                setattr(self, attribute, None)

    def _discard_created_database(self) -> None:
        if self._database_descriptor is None or not _path_matches_descriptor(
            self.path, self._database_descriptor
        ):
            return
        try:
            if self._directory_descriptor is None:
                # Windows refuses to delete a file this process still holds open, so close it first and delete
                # only what still has its identity.
                created = os.fstat(self._database_descriptor)
                os.close(self._database_descriptor)
                self._database_descriptor = None
                if os.path.samestat(self.path.stat(follow_symlinks=False), created):
                    self.path.unlink()
            else:
                os.unlink(self.path.name, dir_fd=self._directory_descriptor)
        except OSError:
            pass

    def _initialize_schema(self) -> None:
        # Read the version and schema objects, then create or validate, all
        # under one write lock: an empty database seen outside that lock may
        # already be receiving its schema from a concurrent opener.
        try:
            self.connection.execute("BEGIN IMMEDIATE")
            try:
                version = int(
                    self.connection.execute("PRAGMA user_version").fetchone()[0]
                )
                if version > SCHEMA_VERSION:
                    raise StorageSchemaError("STORAGE_SCHEMA:FUTURE_VERSION")
                if version not in (0, 1, 2, SCHEMA_VERSION):
                    raise StorageSchemaError("STORAGE_SCHEMA:UNSUPPORTED_VERSION")

                present = _schema_objects(self.connection)
                if version == 0 and not present:
                    self._create_schema()
                    return
                if version in (0, 1, 2):
                    _validate_schema(self.connection, *_schema_contract(version))
                    raise StorageSchemaError("STORAGE_SCHEMA:MIGRATION_REQUIRED")
                _validate_schema(
                    self.connection,
                    _TABLE_COLUMNS_V3,
                    _INDEX_COLUMNS_V3,
                    _FOREIGN_KEYS_V3,
                    _UNIQUE_INDEXES_V3,
                    (*SCHEMA_V1_STATEMENTS, *SCHEMA_V3_STATEMENTS),
                )
                self.connection.commit()
            except BaseException:
                if self.connection.in_transaction:
                    self.connection.rollback()
                raise
        except StorageSchemaError:
            raise
        except sqlite3.Error as exc:
            if self.connection.in_transaction:
                self.connection.rollback()
            raise StorageSchemaError("STORAGE_SCHEMA:INSPECTION_FAILED") from exc

    def _create_schema(self) -> None:
        """Create the schema inside the caller's BEGIN IMMEDIATE transaction."""

        try:
            for statement in (*SCHEMA_V1_STATEMENTS, *SCHEMA_V3_STATEMENTS):
                self.connection.execute(statement)
            _validate_schema(
                self.connection,
                _TABLE_COLUMNS_V3,
                _INDEX_COLUMNS_V3,
                _FOREIGN_KEYS_V3,
                _UNIQUE_INDEXES_V3,
                (*SCHEMA_V1_STATEMENTS, *SCHEMA_V3_STATEMENTS),
            )
            self.connection.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
            self.connection.commit()
        except Exception as exc:
            self.connection.rollback()
            if isinstance(exc, StorageSchemaError):
                raise
            raise StorageSchemaError("STORAGE_SCHEMA:MIGRATION_FAILED") from exc

    def close(self) -> None:
        # Closing a writable SQLite connection can checkpoint or remove WALs.
        require_effects_allowed()
        with self._lock:
            if self._closed:
                return
            self._closed = True
            try:
                self.connection.close()
            finally:
                self._close_descriptors()

    def __enter__(self) -> "Store":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    @staticmethod
    def _run_id(value: int) -> int:
        try:
            parsed = parse_nonnegative_int(
                value, "run_id", maximum=SQLITE_INTEGER_MAX
            )
        except ValueError as exc:
            raise IngestionRunError("INGESTION_RUN:INVALID_ID") from exc
        if parsed == 0:
            raise IngestionRunError("INGESTION_RUN:INVALID_ID")
        return parsed

    @staticmethod
    def _run_timestamp(value: datetime | None) -> datetime:
        try:
            candidate = datetime.now(timezone.utc) if value is None else value
            return parse_timestamp(candidate)
        except ValueError as exc:
            raise IngestionRunError("INGESTION_RUN:INVALID_TIMESTAMP") from exc

    def _assert_write_trusted(self) -> None:
        if self._write_poisoned:
            raise IngestionRunError(RECONCILIATION_REQUIRED)
        self._assert_path_identity()

    def _connection_commit(self) -> None:
        self.connection.commit()

    def _connection_rollback(self) -> None:
        self.connection.rollback()

    def _rollback_run_write(self) -> None:
        try:
            self._connection_rollback()
        except BaseException as exc:
            self._write_poisoned = True
            raise IngestionRunError(RECONCILIATION_REQUIRED) from exc

    def _commit_run_write(self) -> None:
        try:
            self._connection_commit()
        except BaseException as exc:
            self._write_poisoned = True
            try:
                self.connection.rollback()
            except sqlite3.Error:
                pass
            raise IngestionRunError(RECONCILIATION_REQUIRED) from exc

    def _actual_run_counts(self, run_id: int) -> tuple[int, int, int]:
        processed = int(
            self.connection.execute(
                "SELECT COUNT(*) FROM ingestion_run_events WHERE run_id = ?",
                (run_id,),
            ).fetchone()[0]
        )
        detections = int(
            self.connection.execute(
                """
                SELECT COUNT(*)
                FROM detections AS detection
                JOIN ingestion_run_events AS run_event
                  ON run_event.event_id = detection.event_id
                WHERE run_event.run_id = ?
                """,
                (run_id,),
            ).fetchone()[0]
        )
        actions = int(
            self.connection.execute(
                """
                SELECT COUNT(*)
                FROM detection_actions AS link
                JOIN detections AS detection ON detection.id = link.detection_id
                JOIN ingestion_run_events AS run_event
                  ON run_event.event_id = detection.event_id
                WHERE run_event.run_id = ?
                """,
                (run_id,),
            ).fetchone()[0]
        )
        return processed, detections, actions

    def start_ingestion_run(
        self, source: str, *, started_at: datetime | None = None
    ) -> int:
        require_effects_allowed()
        if not isinstance(source, str) or source not in INGESTION_SOURCES:
            raise IngestionRunError("INGESTION_RUN:INVALID_SOURCE")
        started = self._run_timestamp(started_at)
        with self._lock:
            self._assert_write_trusted()
            try:
                self.connection.execute("BEGIN IMMEDIATE")
                if self.connection.execute(
                    "SELECT 1 FROM ingestion_runs WHERE status = 'running' LIMIT 1"
                ).fetchone() is not None:
                    raise IngestionRunError(RECONCILIATION_REQUIRED)
                cursor = self.connection.execute(
                    """
                    INSERT INTO ingestion_runs (
                        started_at, finished_at, source, status,
                        processed_count, detection_count, action_count,
                        receipt_version, failure_code, termination_reason
                    ) VALUES (?, NULL, ?, 'running', 0, 0, 0, 3, NULL, NULL)
                    """,
                    (started.isoformat(), source),
                )
            except BaseException:
                self._rollback_run_write()
                raise
            self._commit_run_write()
            return int(cursor.lastrowid)

    def finish_ingestion_run(
        self,
        run_id: int,
        termination_reason: str,
        *,
        failure_code: str | None = None,
        finished_at: datetime | None = None,
    ) -> dict[str, object]:
        require_effects_allowed()
        safe_run_id = self._run_id(run_id)
        if (
            not isinstance(termination_reason, str)
            or termination_reason
            not in INGESTION_TERMINATION_REASONS - {"reconciliation_required"}
        ):
            raise IngestionRunError("INGESTION_RUN:INVALID_TERMINATION")
        if termination_reason in {"source_exhausted", "event_limit_reached"} and failure_code is not None:
            raise IngestionRunError("INGESTION_RUN:INVALID_FAILURE")
        if termination_reason == "interrupted":
            if failure_code not in (None, "INTERRUPTED"):
                raise IngestionRunError("INGESTION_RUN:INVALID_FAILURE")
            failure_code = "INTERRUPTED"
        if termination_reason == "failed" and (
            not isinstance(failure_code, str)
            or failure_code not in INGESTION_FAILURE_CODES - {"INTERRUPTED"}
        ):
            raise IngestionRunError("INGESTION_RUN:INVALID_FAILURE")
        status = {
            "source_exhausted": "completed",
            "event_limit_reached": "incomplete",
            "interrupted": "failed",
            "failed": "failed",
        }[termination_reason]
        finished = self._run_timestamp(finished_at)

        with self._lock:
            self._assert_write_trusted()
            try:
                self.connection.execute("BEGIN IMMEDIATE")
                row = self.connection.execute(
                    "SELECT started_at, source, status, processed_count, "
                    "detection_count, action_count, receipt_version "
                    "FROM ingestion_runs WHERE id = ?",
                    (safe_run_id,),
                ).fetchone()
                if (
                    row is None
                    or row["status"] != "running"
                    or int(row["receipt_version"]) != 3
                ):
                    raise IngestionRunError("INGESTION_RUN:NOT_ACTIVE")
                started = parse_timestamp(row["started_at"])
                if finished < started:
                    if finished_at is not None:
                        raise IngestionRunError("INGESTION_RUN:INVALID_TIMESTAMP")
                    # The wall clock stepped back (NTP, resume) after the run
                    # started. Refusing would strand the receipt as running
                    # and block every later run, so stamp the earliest time
                    # consistent with the stored start instead.
                    finished = started
                processed_count, detection_count, action_count = (
                    self._actual_run_counts(safe_run_id)
                )
                stored_counts = (
                    int(row["processed_count"]),
                    int(row["detection_count"]),
                    int(row["action_count"]),
                )
                if (
                    stored_counts != (processed_count, detection_count, action_count)
                    or action_count != detection_count
                ):
                    self.connection.execute(
                        """
                        UPDATE ingestion_runs
                        SET status = 'reconciliation_required',
                            processed_count = ?, detection_count = ?, action_count = ?,
                            failure_code = NULL,
                            termination_reason = 'reconciliation_required'
                        WHERE id = ? AND status = 'running' AND receipt_version = 3
                        """,
                        (
                            processed_count,
                            detection_count,
                            action_count,
                            safe_run_id,
                        ),
                    )
                    self._commit_run_write()
                    return {
                        "run_id": safe_run_id,
                        "source": str(row["source"]),
                        "status": "reconciliation_required",
                        "termination_reason": "reconciliation_required",
                        "processed": processed_count,
                        "detections": detection_count,
                        "actions": action_count,
                        "failure_code": None,
                    }
                cursor = self.connection.execute(
                    """
                    UPDATE ingestion_runs
                    SET finished_at = ?, status = ?, failure_code = ?,
                        termination_reason = ?
                    WHERE id = ? AND status = 'running' AND receipt_version = 3
                    """,
                    (
                        finished.isoformat(),
                        status,
                        failure_code,
                        termination_reason,
                        safe_run_id,
                    ),
                )
                if cursor.rowcount != 1:
                    raise IngestionRunError("INGESTION_RUN:NOT_ACTIVE")
            except BaseException:
                self._rollback_run_write()
                raise
            self._commit_run_write()
        return {
            "run_id": safe_run_id,
            "source": str(row["source"]),
            "status": status,
            "termination_reason": termination_reason,
            "processed": processed_count,
            "detections": detection_count,
            "actions": action_count,
            "failure_code": failure_code,
        }

    def pending_ingestion_reconciliation(
        self, limit: int = 100
    ) -> list[dict[str, object]]:
        try:
            safe_limit = parse_nonnegative_int(limit, "limit", maximum=100)
        except ValueError as exc:
            raise IngestionRunError("INGESTION_RUN:INVALID_LIMIT") from exc
        if safe_limit == 0:
            raise IngestionRunError("INGESTION_RUN:INVALID_LIMIT")
        with self._lock:
            rows = self.connection.execute(
                """
                SELECT id, started_at, source, status, processed_count,
                       detection_count, action_count, receipt_version,
                       termination_reason
                FROM ingestion_runs
                WHERE status IN ('running', 'reconciliation_required')
                ORDER BY status DESC, id DESC LIMIT ?
                """,
                (safe_limit,),
            ).fetchall()
        return [
            {
                "run_id": int(row["id"]),
                "started_at": str(row["started_at"]),
                "source": str(row["source"]),
                "status": str(row["status"]),
                "processed": int(row["processed_count"]),
                "detections": int(row["detection_count"]),
                "actions": int(row["action_count"]),
                "receipt_version": int(row["receipt_version"]),
                "termination_reason": row["termination_reason"],
            }
            for row in rows
        ]

    def mark_ingestion_run_reconciliation_required(
        self, run_id: int, *, expected_started_at: datetime
    ) -> dict[str, object]:
        require_effects_allowed()
        safe_run_id = self._run_id(run_id)
        expected = self._run_timestamp(expected_started_at).isoformat()
        with self._lock:
            self._assert_write_trusted()
            try:
                self.connection.execute("BEGIN IMMEDIATE")
                row = self.connection.execute(
                    """
                    SELECT started_at, source, status, processed_count,
                           detection_count, action_count, receipt_version,
                           termination_reason
                    FROM ingestion_runs WHERE id = ?
                    """,
                    (safe_run_id,),
                ).fetchone()
                if row is None or str(row["started_at"]) != expected:
                    raise IngestionRunError("INGESTION_RUN:STALE_RECONCILIATION")
                if row["status"] == "reconciliation_required":
                    self._rollback_run_write()
                    return {
                        "run_id": safe_run_id,
                        "source": str(row["source"]),
                        "status": "reconciliation_required",
                        "termination_reason": "reconciliation_required",
                        "processed": int(row["processed_count"]),
                        "detections": int(row["detection_count"]),
                        "actions": int(row["action_count"]),
                    }
                if row["status"] != "running":
                    raise IngestionRunError("INGESTION_RUN:NOT_ACTIVE")
                processed, detections, actions = self._actual_run_counts(safe_run_id)
                cursor = self.connection.execute(
                    """
                    UPDATE ingestion_runs
                    SET status = 'reconciliation_required',
                        processed_count = ?, detection_count = ?, action_count = ?,
                        receipt_version = 3, failure_code = NULL,
                        termination_reason = 'reconciliation_required'
                    WHERE id = ? AND started_at = ? AND status = 'running'
                    """,
                    (processed, detections, actions, safe_run_id, expected),
                )
                if cursor.rowcount != 1:
                    raise IngestionRunError("INGESTION_RUN:STALE_RECONCILIATION")
            except BaseException:
                self._rollback_run_write()
                raise
            self._commit_run_write()
        return {
            "run_id": safe_run_id,
            "source": str(row["source"]),
            "status": "reconciliation_required",
            "termination_reason": "reconciliation_required",
            "processed": processed,
            "detections": detections,
            "actions": actions,
        }

    @staticmethod
    def _event_values(event: PacketEvent) -> tuple[object, ...]:
        byte_count = parse_nonnegative_int(
            event.byte_count, "byte_count", maximum=SQLITE_INTEGER_MAX
        )
        dns_query_length = (
            None
            if event.dns_query_length is None
            else parse_nonnegative_int(
                event.dns_query_length,
                "dns_query_length",
                maximum=SQLITE_INTEGER_MAX,
            )
        )
        metadata = validate_packet_metadata(event.metadata)
        return (
            event.observed_at.isoformat(),
            event.src_ip,
            event.dst_ip,
            event.protocol,
            event.src_port,
            event.dst_port,
            json.dumps(sorted(event.tcp_flags)),
            dns_query_length,
            byte_count,
            event.interface,
            json.dumps(metadata, sort_keys=True, allow_nan=False),
        )

    @staticmethod
    def _detection_values(detection: DetectionResult) -> tuple[object, ...]:
        evidence = validate_metadata(detection.evidence)
        return (
            detection.detected_at.isoformat(),
            detection.rule_id,
            detection.severity,
            detection.src_ip,
            detection.dst_ip,
            detection.message,
            json.dumps(evidence, sort_keys=True, allow_nan=False),
            detection.recommendation,
            detection.suppressed_reason,
        )

    @staticmethod
    def _action_values(action: ActionRecord) -> tuple[object, ...]:
        details = validate_metadata(action.details)
        return (
            action.created_at.isoformat(),
            action.action,
            action.target,
            action.status,
            action.reason,
            action.expires_at.isoformat() if action.expires_at else None,
            json.dumps(details, sort_keys=True, allow_nan=False),
        )

    def _insert_event(self, values: tuple[object, ...]) -> int:
        cursor = self.connection.execute(
            """
            INSERT INTO events (
                observed_at, src_ip, dst_ip, protocol, src_port, dst_port,
                tcp_flags, dns_query_length, byte_count, interface, metadata_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            values,
        )
        return int(cursor.lastrowid)

    def record_event_bundle(
        self,
        event: PacketEvent,
        detections: list[DetectionResult] | tuple[DetectionResult, ...],
        actions: list[ActionRecord] | tuple[ActionRecord, ...],
        *,
        run_id: int | None = None,
    ) -> int:
        """Commit one event and its complete Stage 0 decision ledger atomically."""

        require_effects_allowed()
        safe_run_id = None if run_id is None else self._run_id(run_id)
        event_values = self._event_values(event)
        if type(detections) not in (list, tuple) or type(actions) not in (list, tuple):
            raise IngestionRunError("INGESTION_RUN:INVALID_BUNDLE")
        if (
            len(detections) != len(actions)
            or len(detections) > MAX_DETECTIONS_PER_EVENT
        ):
            raise IngestionRunError("INGESTION_RUN:INVALID_BUNDLE")
        if not all(isinstance(item, DetectionResult) for item in detections) or not all(
            isinstance(item, ActionRecord) for item in actions
        ):
            raise IngestionRunError("INGESTION_RUN:INVALID_BUNDLE")
        detection_items = tuple(detections)
        action_items = tuple(actions)
        detection_values = tuple(self._detection_values(item) for item in detection_items)
        action_values = tuple(self._action_values(item) for item in action_items)
        for detection in detection_items:
            if (
                detection.detected_at != event.observed_at
                or detection.src_ip != event.src_ip
                or detection.dst_ip != event.dst_ip
            ):
                raise IngestionRunError("INGESTION_RUN:INVALID_BUNDLE")

        with self._lock:
            self._assert_write_trusted()
            if not self._event_batch:
                self._ensure_capacity()
            try:
                if not self._event_batch:
                    self.connection.execute("BEGIN IMMEDIATE")
                event_id = self._insert_event(event_values)
                if safe_run_id is not None:
                    association = self.connection.execute(
                        """
                        INSERT INTO ingestion_run_events (run_id, event_id)
                        SELECT ?, ?
                        WHERE EXISTS (
                            SELECT 1 FROM ingestion_runs
                            WHERE id = ? AND status = 'running'
                              AND receipt_version = 3
                        )
                        """,
                        (safe_run_id, event_id, safe_run_id),
                    )
                    if association.rowcount != 1:
                        raise IngestionRunError("INGESTION_RUN:NOT_ACTIVE")
                for detection_row, action_row in zip(
                    detection_values, action_values, strict=True
                ):
                    detection_cursor = self.connection.execute(
                        """
                        INSERT INTO detections (
                            event_id, detected_at, rule_id, severity, src_ip, dst_ip,
                            message, evidence_json, recommendation, suppressed_reason
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (event_id, *detection_row),
                    )
                    action_cursor = self.connection.execute(
                        """
                        INSERT INTO actions (
                            created_at, action, target, status, reason, expires_at,
                            details_json
                        ) VALUES (?, ?, ?, ?, ?, ?, ?)
                        """,
                        action_row,
                    )
                    self.connection.execute(
                        """
                        INSERT INTO detection_actions (detection_id, action_id)
                        VALUES (?, ?)
                        """,
                        (
                            int(detection_cursor.lastrowid),
                            int(action_cursor.lastrowid),
                        ),
                    )
                if safe_run_id is not None:
                    counter = self.connection.execute(
                        """
                        UPDATE ingestion_runs
                        SET processed_count = processed_count + 1,
                            detection_count = detection_count + ?,
                            action_count = action_count + ?
                        WHERE id = ? AND status = 'running'
                          AND receipt_version = 3
                        """,
                        (
                            len(detection_items),
                            len(action_items),
                            safe_run_id,
                        ),
                    )
                    if counter.rowcount != 1:
                        raise IngestionRunError("INGESTION_RUN:NOT_ACTIVE")
            except BaseException:
                self._rollback_run_write()
                raise
            if not self._event_batch:
                self._commit_run_write()
            return event_id

    def record_event_bundles(self, bundles, *, run_id=None):
        """Commit a bounded ordered batch; every event keeps its linked ledger."""
        require_effects_allowed()
        if type(bundles) not in (list, tuple) or not 1 <= len(bundles) <= 256:
            raise IngestionRunError("INGESTION_RUN:INVALID_BATCH")
        with self._lock:
            if self._event_batch:
                raise IngestionRunError("INGESTION_RUN:BATCH_ACTIVE")
            self._assert_write_trusted()
            self._ensure_capacity()
            self.connection.execute("BEGIN IMMEDIATE")
            self._event_batch = True
            try:
                result = [self.record_event_bundle(event, detections, actions, run_id=run_id)
                          for event, detections, actions in bundles]
                self._commit_run_write()
                return result
            except BaseException:
                self._rollback_run_write()
                raise
            finally:
                self._event_batch = False

    def record_event(self, event: PacketEvent, *, run_id: int | None = None) -> int:
        require_effects_allowed()
        if run_id is not None:
            self._run_id(run_id)
            raise IngestionRunError("INGESTION_RUN:ATOMIC_WRITE_REQUIRED")
        values = self._event_values(event)
        with self._lock, self.connection:
            self._assert_write_trusted()
            self._ensure_capacity()
            return self._insert_event(values)

    def record_detection(self, event_id: int, detection: DetectionResult) -> int:
        require_effects_allowed()
        values = self._detection_values(detection)
        with self._lock, self.connection:
            self._assert_write_trusted()
            self._ensure_capacity()
            if self.connection.execute(
                "SELECT 1 FROM ingestion_run_events WHERE event_id = ?",
                (event_id,),
            ).fetchone() is not None:
                raise IngestionRunError("INGESTION_RUN:ATOMIC_WRITE_REQUIRED")
            cursor = self.connection.execute(
                """
                INSERT INTO detections (
                    event_id, detected_at, rule_id, severity, src_ip, dst_ip,
                    message, evidence_json, recommendation, suppressed_reason
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event_id,
                    *values,
                ),
            )
            return int(cursor.lastrowid)

    def record_action(self, action: ActionRecord) -> int:
        require_effects_allowed()
        values = self._action_values(action)
        with self._lock, self.connection:
            self._assert_write_trusted()
            self._ensure_capacity()
            cursor = self.connection.execute(
                """
                INSERT INTO actions (
                    created_at, action, target, status, reason, expires_at, details_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                values,
            )
            return int(cursor.lastrowid)

    def summary(self) -> dict[str, Any]:
        with self._lock:
            event_count = self.connection.execute("SELECT COUNT(*) FROM events").fetchone()[0]
            detection_count = self.connection.execute("SELECT COUNT(*) FROM detections").fetchone()[0]
            action_count = self.connection.execute("SELECT COUNT(*) FROM actions").fetchone()[0]
            active_threats = self.connection.execute(
                "SELECT COUNT(*) FROM detections WHERE severity IN ('HIGH', 'CRITICAL')"
            ).fetchone()[0]
            return {
                "events": int(event_count),
                "detections": int(detection_count),
                "actions": int(action_count),
                "high_or_critical": int(active_threats),
            }

    def recent(self, limit: int = 50) -> list[dict[str, Any]]:
        safe_limit = max(1, min(int(limit), 200))
        with self._lock:
            rows = self.connection.execute(
                """
                SELECT detected_at, rule_id, severity, src_ip, dst_ip, message,
                       evidence_json, recommendation, suppressed_reason
                FROM detections
                ORDER BY id DESC LIMIT ?
                """,
                (safe_limit,),
            ).fetchall()
        result: list[dict[str, Any]] = []
        for row in rows:
            result.append(
                {
                    "detected_at": row["detected_at"],
                    "rule_id": row["rule_id"],
                    "severity": row["severity"],
                    "src_ip": row["src_ip"],
                    "dst_ip": row["dst_ip"],
                    "message": row["message"],
                    "evidence": json.loads(row["evidence_json"]),
                    "recommendation": row["recommendation"],
                    "suppressed_reason": row["suppressed_reason"],
                }
            )
        return result

    # Newest start per (source, destination, port): a SYN without ACK, or a flagless flow record.
    _LATERAL_HISTORY_QUERY = (
        "SELECT src_ip, dst_ip, dst_port, MAX(observed_at) AS last_start, COUNT(*) AS starts FROM events "
        "WHERE observed_at >= ? AND protocol = 'TCP' AND dst_port IN ({ports}) "
        "AND ((tcp_flags LIKE '%SYN%' AND tcp_flags NOT LIKE '%ACK%') OR tcp_flags IN ('[]', '')) "
        "GROUP BY src_ip, dst_ip, dst_port ORDER BY last_start DESC LIMIT ?"
    )

    def lateral_history(
        self, ports: tuple[int, ...], since: datetime, limit: int
    ) -> tuple[datetime | None, list[tuple[str, str, int, datetime, int]]]:
        """The oldest event at or after `since`, and the newest admin-port start and start count per pair since then.

        Read by the service at start, so LATERAL_NEW_EDGE keeps the pairs it learned across restarts."""
        if not isinstance(since, datetime) or since.tzinfo is None:
            raise ValueError("lateral history needs a timezone-aware start")
        safe_ports = tuple(int(port) for port in ports if 1 <= int(port) <= 65535)
        if not safe_ports or limit < 1:
            return None, []
        start = since.astimezone(timezone.utc).isoformat()
        query = self._LATERAL_HISTORY_QUERY.format(ports=",".join("?" * len(safe_ports)))
        with self._lock:
            first = self.connection.execute(
                "SELECT MIN(observed_at) FROM events WHERE observed_at >= ?", (start,)
            ).fetchone()[0]
            if first is None:
                return None, []
            rows = self.connection.execute(query, (start, *safe_ports, int(limit))).fetchall()
        edges = []
        for row in rows:
            try:
                edges.append((row[0], row[1], int(row[2]), datetime.fromisoformat(row[3]), int(row[4])))
            except (TypeError, ValueError):
                continue
        try:
            earliest = datetime.fromisoformat(first)
        except (TypeError, ValueError):
            return None, []
        return earliest, edges

    @staticmethod
    def _retention_cutoff(before: datetime) -> str:
        if not isinstance(before, datetime) or before.tzinfo is None:
            raise ValueError("retention cutoff must be a timezone-aware datetime")
        try:
            offset = before.utcoffset()
        except (OverflowError, ValueError) as exc:
            raise ValueError("retention cutoff is outside the supported UTC range") from exc
        if offset is None:
            raise ValueError("retention cutoff must be a timezone-aware datetime")
        try:
            return before.astimezone(timezone.utc).isoformat()
        except (OverflowError, ValueError) as exc:
            raise ValueError("retention cutoff is outside the supported UTC range") from exc

    @staticmethod
    def _retention_batch_limit(batch_limit: int) -> int:
        if isinstance(batch_limit, bool) or not isinstance(batch_limit, int):
            raise RetentionError("RETENTION:INVALID_BATCH_LIMIT")
        try:
            parsed = parse_nonnegative_int(
                batch_limit,
                "batch_limit",
                maximum=MAX_RETENTION_BATCH_ROWS,
            )
        except ValueError as exc:
            raise RetentionError("RETENTION:INVALID_BATCH_LIMIT") from exc
        if parsed == 0:
            raise RetentionError("RETENTION:INVALID_BATCH_LIMIT")
        return parsed

    @staticmethod
    def _valid_retention_token(preview_token: object) -> bool:
        if not isinstance(preview_token, str) or not preview_token.startswith(
            "sha256:"
        ):
            return False
        digest = preview_token.removeprefix("sha256:")
        return len(digest) == 64 and all(char in "0123456789abcdef" for char in digest)

    def _retention_store_identity(self) -> str:
        self._assert_path_identity()
        if self._database_descriptor is None:
            raise RetentionError("RETENTION:IDENTITY_UNVERIFIED")
        try:
            info = os.fstat(self._database_descriptor)
        except OSError as exc:
            raise RetentionError("RETENTION:IDENTITY_UNVERIFIED") from exc
        identity = f"{info.st_dev}:{info.st_ino}:{SCHEMA_VERSION}".encode("ascii")
        return f"sha256:{hashlib.sha256(identity).hexdigest()}"

    def _assert_retention_ready(self) -> None:
        if self.connection.in_transaction:
            raise RetentionError("RETENTION:ACTIVE_TRANSACTION")
        self._assert_no_retention_blocking_run()

    def _assert_no_retention_blocking_run(self) -> None:
        """Refuse retention while any receipt still holds evidence open.

        A ``running`` receipt is an active (or orphaned) writer. A
        ``reconciliation_required`` receipt is terminal, but its preserved rows
        await an evidence-disposition decision that has no transition yet
        (docs/ingestion-integrity.md), so it keeps blocking retention -- under
        its own code, because no run is active and stopping ingestion cannot
        clear it.
        """

        statuses = {
            str(row[0])
            for row in self.connection.execute(
                "SELECT DISTINCT status FROM ingestion_runs "
                "WHERE status IN ('running', 'reconciliation_required')"
            )
        }
        if "running" in statuses:
            raise RetentionError("RETENTION:ACTIVE_RUN")
        if statuses:
            raise RetentionError(RETENTION_RECONCILIATION_EVIDENCE_HELD)

    def _retention_candidates(
        self, cutoff: str, batch_limit: int
    ) -> tuple[tuple[str, tuple[int, ...]], ...]:
        remaining = batch_limit
        candidates: list[tuple[str, tuple[int, ...]]] = []
        detection_rows = self.connection.execute(
            "SELECT id FROM detections WHERE detected_at < ? "
            "ORDER BY detected_at, id LIMIT ?",
            (cutoff, remaining),
        ).fetchall()
        detection_ids = tuple(int(row[0]) for row in detection_rows)
        candidates.append(("detections", detection_ids))
        remaining -= len(detection_ids)

        event_ids: tuple[int, ...] = ()
        if remaining:
            if detection_ids:
                placeholders = ",".join("?" for _ in detection_ids)
                event_statement = (
                    "SELECT event.id FROM events AS event "
                    "WHERE event.observed_at < ? AND NOT EXISTS ("
                    "SELECT 1 FROM detections AS detection "
                    "WHERE detection.event_id = event.id "
                    f"AND detection.id NOT IN ({placeholders})) "
                    "ORDER BY event.observed_at, event.id LIMIT ?"
                )
                event_parameters = (cutoff, *detection_ids, remaining)
            else:
                event_statement = (
                    "SELECT event.id FROM events AS event "
                    "WHERE event.observed_at < ? AND NOT EXISTS ("
                    "SELECT 1 FROM detections AS detection "
                    "WHERE detection.event_id = event.id) "
                    "ORDER BY event.observed_at, event.id LIMIT ?"
                )
                event_parameters = (cutoff, remaining)
            event_rows = self.connection.execute(
                event_statement, event_parameters
            ).fetchall()
            event_ids = tuple(int(row[0]) for row in event_rows)
        candidates.append(("events", event_ids))
        remaining -= len(event_ids)

        action_ids: tuple[int, ...] = ()
        if remaining:
            if detection_ids:
                placeholders = ",".join("?" for _ in detection_ids)
                action_statement = (
                    "SELECT action.id FROM actions AS action "
                    "WHERE action.created_at < ? AND NOT EXISTS ("
                    "SELECT 1 FROM detection_actions AS link "
                    "WHERE link.action_id = action.id "
                    f"AND link.detection_id NOT IN ({placeholders})) "
                    "ORDER BY action.created_at, action.id LIMIT ?"
                )
                action_parameters = (cutoff, *detection_ids, remaining)
            else:
                action_statement = (
                    "SELECT action.id FROM actions AS action "
                    "WHERE action.created_at < ? AND NOT EXISTS ("
                    "SELECT 1 FROM detection_actions AS link "
                    "WHERE link.action_id = action.id) "
                    "ORDER BY action.created_at, action.id LIMIT ?"
                )
                action_parameters = (cutoff, remaining)
            action_rows = self.connection.execute(
                action_statement,
                action_parameters,
            ).fetchall()
            action_ids = tuple(int(row[0]) for row in action_rows)
        candidates.append(("actions", action_ids))
        return tuple(candidates)

    def _retention_candidates_exist(self, cutoff: str) -> bool:
        statements = (
            "SELECT 1 FROM detections WHERE detected_at < ? LIMIT 1",
            "SELECT 1 FROM events AS event WHERE event.observed_at < ? "
            "AND NOT EXISTS (SELECT 1 FROM detections AS detection "
            "WHERE detection.event_id = event.id) LIMIT 1",
            "SELECT 1 FROM actions AS action WHERE action.created_at < ? "
            "AND NOT EXISTS (SELECT 1 FROM detection_actions AS link "
            "WHERE link.action_id = action.id) LIMIT 1",
        )
        return any(
            self.connection.execute(statement, (cutoff,)).fetchone() is not None
            for statement in statements
        )

    @staticmethod
    def _retention_token(
        *,
        store_identity: str,
        cutoff: str,
        batch_limit: int,
        candidates: tuple[tuple[str, tuple[int, ...]], ...],
    ) -> str:
        payload = {
            "schema": RETENTION_RECEIPT_VERSION,
            "store_identity": store_identity,
            "cutoff": cutoff,
            "batch_limit": batch_limit,
            "candidates": {
                table: list(identifiers) for table, identifiers in candidates
            },
        }
        encoded = json.dumps(
            payload, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
        return f"sha256:{hashlib.sha256(encoded).hexdigest()}"

    def _rollback_retention_write(self) -> None:
        try:
            self._connection_rollback()
        except BaseException as exc:
            self._write_poisoned = True
            raise RetentionError(RETENTION_RECONCILIATION_REQUIRED) from exc

    def _commit_retention_write(self) -> None:
        try:
            self._connection_commit()
        except BaseException as exc:
            self._write_poisoned = True
            try:
                self.connection.rollback()
            except sqlite3.Error:
                pass
            raise RetentionError(RETENTION_RECONCILIATION_REQUIRED) from exc

    def preview_purge(
        self,
        before: datetime,
        *,
        batch_limit: int = DEFAULT_RETENTION_BATCH_ROWS,
    ) -> dict[str, object]:
        """Describe one finite purge batch without changing audit evidence."""

        require_effects_allowed()
        cutoff = self._retention_cutoff(before)
        safe_limit = self._retention_batch_limit(batch_limit)
        with self._lock:
            self._assert_write_trusted()
            self._assert_retention_ready()
            self.connection.execute("BEGIN")
            try:
                store_identity = self._retention_store_identity()
                self._assert_no_retention_blocking_run()
                candidates = self._retention_candidates(cutoff, safe_limit)
                preview_token = self._retention_token(
                    store_identity=store_identity,
                    cutoff=cutoff,
                    batch_limit=safe_limit,
                    candidates=candidates,
                )
            except BaseException:
                self._rollback_retention_write()
                raise
            self._rollback_retention_write()

        counts = {
            table: len(identifiers) for table, identifiers in candidates
        }
        candidate_total = sum(counts.values())
        return {
            "receipt_version": RETENTION_RECEIPT_VERSION,
            "store_identity": store_identity,
            "cutoff": cutoff,
            "batch_limit": safe_limit,
            "candidate_counts": counts,
            "candidate_total": candidate_total,
            "batch_full": candidate_total == safe_limit,
            "preview_token": preview_token,
        }

    def purge_before(
        self,
        before: datetime,
        *,
        batch_limit: int = DEFAULT_RETENTION_BATCH_ROWS,
        preview_token: str | None = None,
    ) -> dict[str, object]:
        """Apply exactly one preview-bound, finite retention batch."""

        require_effects_allowed()
        cutoff = self._retention_cutoff(before)
        safe_limit = self._retention_batch_limit(batch_limit)

        with self._lock:
            self._assert_write_trusted()
            if not self._valid_retention_token(preview_token):
                raise RetentionError("RETENTION:INVALID_PREVIEW_TOKEN")
            self._assert_retention_ready()
            try:
                self.connection.execute("BEGIN IMMEDIATE")
                store_identity = self._retention_store_identity()
                self._assert_no_retention_blocking_run()
                candidates = self._retention_candidates(cutoff, safe_limit)
                actual_token = self._retention_token(
                    store_identity=store_identity,
                    cutoff=cutoff,
                    batch_limit=safe_limit,
                    candidates=candidates,
                )
                if not hmac.compare_digest(preview_token, actual_token):
                    raise RetentionError("RETENTION:STALE_PREVIEW")

                deleted: dict[str, int] = {}
                for table, identifiers in candidates:
                    if not identifiers:
                        deleted[table] = 0
                        continue
                    placeholders = ",".join("?" for _ in identifiers)
                    cursor = self.connection.execute(
                        f"DELETE FROM {table} WHERE id IN ({placeholders})",
                        identifiers,
                    )
                    if cursor.rowcount != len(identifiers):
                        raise RetentionError("RETENTION:CANDIDATE_CHANGED")
                    deleted[table] = int(cursor.rowcount)
                self._assert_path_identity()
                complete = not self._retention_candidates_exist(cutoff)
            except BaseException:
                if self.connection.in_transaction:
                    self._rollback_retention_write()
                raise
            self._commit_retention_write()

        return {
            "receipt_version": RETENTION_RECEIPT_VERSION,
            "store_identity": store_identity,
            "cutoff": cutoff,
            "batch_limit": safe_limit,
            "preview_token": actual_token,
            "deleted": deleted,
            "deleted_total": sum(deleted.values()),
            "complete": complete,
        }


class _DashboardQueryBudget:
    """Cooperative SQLite work budget, scoped to one serialized served read."""

    def __init__(self) -> None:
        self.deadline = monotonic() + DASHBOARD_QUERY_SECONDS
        self.steps = 0

    def expired(self) -> bool:
        return self.steps >= DASHBOARD_QUERY_VM_STEPS or monotonic() >= self.deadline

    def progress(self) -> int:
        self.steps += DASHBOARD_QUERY_PROGRESS_STEPS
        return int(self.expired())


class DashboardStore:
    """Read-only, least-data view of an existing private audit database."""

    EVENT_FIELDS = ("detected_at", "rule_id", "severity", "src_ip", "message")
    INGESTION_RUN_FIELDS = (
        "id",
        "started_at",
        "finished_at",
        "source",
        "status",
        "processed_count",
        "detection_count",
        "action_count",
        "receipt_version",
        "failure_code",
        "termination_reason",
    )
    _AUTHORIZED_READS: ClassVar[dict] = {
        "events": frozenset({""}),
        "detections": frozenset({"", *EVENT_FIELDS}),
        "actions": frozenset({""}),
        "ingestion_runs": frozenset({"", *INGESTION_RUN_FIELDS}),
    }

    def __init__(self, path: str | Path):
        self.path = _resolve_top_level_system_alias(
            _absolute_database_path(path, "DASHBOARD_STORE")
        )
        self._lock = RLock()
        self._closed = False
        self._directory_descriptor: int | None = None
        self._database_descriptor: int | None = None
        if sqlite3.sqlite_version_info < MINIMUM_READ_ONLY_WAL_SQLITE:
            raise StorageSchemaError("DASHBOARD_STORE:UNSUPPORTED_SQLITE")
        try:
            self._directory_descriptor = _open_private_directory(
                self.path.parent, create=False, prefix="DASHBOARD_STORE"
            )
            self._database_descriptor, _ = _open_private_database(
                self.path,
                self._directory_descriptor,
                writable=False,
                create=False,
                prefix="DASHBOARD_STORE",
            )
            self._sqlite_path = _anchored_database_path(
                self._database_descriptor, self.path, "DASHBOARD_STORE"
            )
            # A legitimate writer opening or closing this database (another
            # process's Store) creates and removes -journal/-wal/-shm entries
            # in the admitted directory. An open whose window saw that churn,
            # as a directory-generation change or a momentarily mixed sidecar
            # set, closes every connection of that attempt unserved and
            # repeats the whole sequence -- identity and sidecar validation,
            # the preflight choice, fresh generation baselines and both
            # served-connection proofs -- after a short pause, until one
            # attempt passes or _DASHBOARD_SETTLE_SECONDS elapse. This is safe
            # because the connection kept is always one whose own attempt
            # passed every check, so a retry accepts nothing a single attempt
            # would refuse; a change that persists for the whole bound still
            # refuses, every other refusal is final, and served reads keep
            # checking against the kept attempt's generation.
            settle_deadline = monotonic() + _DASHBOARD_SETTLE_SECONDS
            pause = 0.005
            while True:
                try:
                    self._open_served_connection()
                    break
                except StorageSchemaError as exc:
                    if (
                        str(exc) not in _DASHBOARD_SETTLING_ERRORS
                        or monotonic() >= settle_deadline
                    ):
                        raise
                sleep(pause)
                pause = min(pause * 2, 0.1)
        except StorageSchemaError:
            self._close_descriptors()
            raise
        except (OSError, sqlite3.Error) as exc:
            self._close_descriptors()
            raise StorageSchemaError("DASHBOARD_STORE:OPEN_FAILED") from exc

    def _open_served_connection(self) -> None:
        """Make one complete open attempt, closing all its connections on failure."""
        connection: sqlite3.Connection | None = None
        preflight: sqlite3.Connection | None = None
        coordination: sqlite3.Connection | None = None
        try:
            sidecars = self._assert_path_identity()

            # Without live WAL coordination files, validate the immutable main
            # database first. This preflight cannot create WAL/SHM while refusing
            # a missing, corrupt, or incompatible database. Served reads never use
            # immutable mode because they must observe committed WAL records.
            if not sidecars:
                preflight = self._connect("mode=ro&immutable=1&cache=private")
                preflight_generation = _directory_generation(
                    self._directory_descriptor
                )
                self._enable_query_only(preflight)
                self._validate_current_schema(preflight)
                self._assert_path_identity()
                self._assert_directory_generation(preflight_generation)
                preflight.close()
                preflight = None

            # Establish and validate any required WAL coordination files on a
            # connection that is never served. Keeping it open makes the final
            # connection's directory-entry generation invariant strict.
            coordination = self._connect("mode=ro&cache=private")
            self._enable_query_only(coordination)
            self._validate_current_schema(coordination)
            self._assert_path_identity()
            served_generation = _directory_generation(
                self._directory_descriptor
            )

            connection = self._connect("mode=ro&cache=private")
            self._connection = connection
            self._enable_query_only(connection)
            self._validate_current_schema(connection)
            self._assert_path_identity()
            self._assert_directory_generation(served_generation)
            self._install_authorizer()
            coordination.close()
            coordination = None
            self._assert_path_identity()
            self._assert_directory_generation(served_generation)
            self._served_directory_generation = served_generation
        except BaseException:
            for opened in (preflight, connection, coordination):
                if opened is not None:
                    try:
                        opened.close()
                    except sqlite3.Error:
                        pass
            self._connection = None
            raise

    def _connect(self, parameters: str) -> sqlite3.Connection:
        self._assert_path_identity()
        opening_generation = _directory_generation(self._directory_descriptor)
        connection: sqlite3.Connection | None = None
        try:
            anchor: Path | None = self._sqlite_path
            if sys.platform == "darwin":
                # Native SQLite cannot coordinate a WAL reader using /dev/fd/N
                # (SQLITE_CANTOPEN observed on both Mac architectures). Open
                # the already admitted canonical path using the same verified
                # descriptor-identity connect as the Darwin writer. Keep every
                # read-only parameter, schema, sidecar and generation check.
                if self._database_descriptor is None or self._directory_descriptor is None:
                    _raise_path_error("DASHBOARD_STORE", "DESCRIPTOR_PATH_UNAVAILABLE")
                connection = _connect_verified_sqlite(
                    f"{self.path.as_uri()}?{parameters}", self.path,
                    self._database_descriptor, self._directory_descriptor,
                    "DASHBOARD_STORE", timeout=DASHBOARD_SQLITE_BUSY_SECONDS,
                    isolation_level=None, check_same_thread=False,
                )
                anchor = None
            else:
                with _DATABASE_OPEN_LOCK:
                    connection = sqlite3.connect(
                        f"{self._sqlite_path.as_uri()}?{parameters}",
                        uri=True,
                        timeout=DASHBOARD_SQLITE_BUSY_SECONDS,
                        isolation_level=None,
                        check_same_thread=False,
                    )
            _validate_connection_path(
                connection, self.path, "DASHBOARD_STORE", anchor=anchor
            )
            self._assert_path_identity()
            self._assert_directory_generation(opening_generation)
            connection.row_factory = sqlite3.Row
            return connection
        except Exception as exc:
            if connection is not None:
                try:
                    connection.close()
                except sqlite3.Error:
                    pass
            try:
                self._assert_path_identity()
            except StorageSchemaError as identity_error:
                raise identity_error from exc
            raise

    @staticmethod
    def _enable_query_only(connection: sqlite3.Connection) -> None:
        try:
            connection.execute("PRAGMA query_only=ON")
            enabled = int(connection.execute("PRAGMA query_only").fetchone()[0])
        except sqlite3.Error as exc:
            raise StorageSchemaError(
                "DASHBOARD_STORE:READ_ONLY_REQUIRED"
            ) from exc
        if enabled != 1:
            raise StorageSchemaError("DASHBOARD_STORE:READ_ONLY_REQUIRED")

    @staticmethod
    def _validate_current_schema(connection: sqlite3.Connection) -> None:
        try:
            connection.execute("BEGIN")
            version = int(connection.execute("PRAGMA user_version").fetchone()[0])
            if version != SCHEMA_VERSION:
                raise StorageSchemaError("DASHBOARD_STORE:INCOMPATIBLE_SCHEMA")
            _validate_schema(
                connection,
                _TABLE_COLUMNS_V3,
                _INDEX_COLUMNS_V3,
                _FOREIGN_KEYS_V3,
                _UNIQUE_INDEXES_V3,
                (*SCHEMA_V1_STATEMENTS, *SCHEMA_V3_STATEMENTS),
            )
        except StorageSchemaError as exc:
            raise StorageSchemaError(
                "DASHBOARD_STORE:INCOMPATIBLE_SCHEMA"
            ) from exc
        except (TypeError, ValueError, sqlite3.Error) as exc:
            raise StorageSchemaError(
                "DASHBOARD_STORE:INCOMPATIBLE_SCHEMA"
            ) from exc
        finally:
            if connection.in_transaction:
                connection.rollback()

    @classmethod
    def _authorize(
        cls,
        action: int,
        first: str | None,
        second: str | None,
        database: str | None,
        _source: str | None,
    ) -> int:
        if action == sqlite3.SQLITE_SELECT:
            return sqlite3.SQLITE_OK
        if action == sqlite3.SQLITE_FUNCTION and second == "count":
            return sqlite3.SQLITE_OK
        if action == sqlite3.SQLITE_PRAGMA and first == "query_only" and second is None:
            return sqlite3.SQLITE_OK
        if action == sqlite3.SQLITE_READ and database in ("main", None):
            if second in cls._AUTHORIZED_READS.get(first or "", frozenset()):
                return sqlite3.SQLITE_OK
        return sqlite3.SQLITE_DENY

    def _install_authorizer(self) -> None:
        try:
            self._connection.set_authorizer(self._authorize)
        except sqlite3.Error as exc:
            raise StorageSchemaError(
                "DASHBOARD_STORE:READ_ONLY_REQUIRED"
            ) from exc

    @staticmethod
    def _validate_sidecar_state(sidecars: frozenset[str]) -> None:
        if "-journal" in sidecars or (("-wal" in sidecars) != ("-shm" in sidecars)):
            raise StorageSchemaError("DASHBOARD_STORE:UNSAFE_SIDECAR_STATE")

    def _assert_path_identity(self) -> frozenset[str]:
        if self._database_descriptor is None or not _path_matches_descriptor(
            self.path, self._database_descriptor
        ):
            _raise_path_error("DASHBOARD_STORE", "DATABASE_CHANGED")
        if self._directory_descriptor is not None and not _path_matches_descriptor(
            self.path.parent, self._directory_descriptor
        ):
            _raise_path_error("DASHBOARD_STORE", "DIRECTORY_CHANGED")
        _validate_private_database_stat(
            os.fstat(self._database_descriptor),
            writable=False,
            prefix="DASHBOARD_STORE",
        )
        if self._directory_descriptor is not None:
            _validate_private_directory_stat(
                os.fstat(self._directory_descriptor), "DASHBOARD_STORE"
            )
        sidecars = _validate_sqlite_sidecars(
            self.path,
            self._directory_descriptor,
            writable=False,
            prefix="DASHBOARD_STORE",
        )
        self._validate_sidecar_state(sidecars)
        return sidecars

    def _assert_directory_generation(
        self, expected: tuple[int, ...] | None
    ) -> None:
        if _directory_generation(self._directory_descriptor) != expected:
            _raise_path_error("DASHBOARD_STORE", "DIRECTORY_CHANGED")

    def _assert_served_identity(self) -> None:
        self._assert_path_identity()
        self._assert_directory_generation(self._served_directory_generation)

    def _close_descriptors(self) -> None:
        for attribute in ("_database_descriptor", "_directory_descriptor"):
            descriptor = getattr(self, attribute)
            if descriptor is not None:
                try:
                    os.close(descriptor)
                except OSError:
                    pass
                setattr(self, attribute, None)

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            try:
                self._connection.close()
            finally:
                self._close_descriptors()

    def __enter__(self) -> "DashboardStore":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    @contextmanager
    def _bounded_read(self):
        if not self._lock.acquire(timeout=DASHBOARD_READ_LOCK_SECONDS):
            raise StorageSchemaError("DASHBOARD_STORE:READ_BUSY")
        try:
            self._assert_served_identity()
            budget = _DashboardQueryBudget()
            installed = False
            try:
                self._connection.set_progress_handler(
                    budget.progress, DASHBOARD_QUERY_PROGRESS_STEPS
                )
                installed = True
                yield
                # Short statements may never reach a progress callback. Do not
                # publish a result that completed after the cooperative deadline.
                if budget.expired():
                    raise StorageSchemaError("DASHBOARD_STORE:READ_BUDGET_EXCEEDED")
            except sqlite3.Error as exc:
                if budget.expired():
                    raise StorageSchemaError(
                        "DASHBOARD_STORE:READ_BUDGET_EXCEEDED"
                    ) from None
                raise StorageSchemaError("DASHBOARD_STORE:READ_FAILED") from exc
            finally:
                try:
                    if installed:
                        self._connection.set_progress_handler(None, 0)
                except sqlite3.Error:
                    raise StorageSchemaError("DASHBOARD_STORE:READ_FAILED") from None
                finally:
                    self._assert_served_identity()
        finally:
            self._lock.release()

    def summary(self) -> dict[str, int]:
        with self._bounded_read():
            cursor: sqlite3.Cursor | None = None
            try:
                cursor = self._connection.execute(
                    """
                    SELECT
                        (SELECT COUNT(*) FROM events) AS events,
                        (SELECT COUNT(*) FROM detections) AS detections,
                        (SELECT COUNT(*) FROM actions) AS actions,
                        (SELECT COUNT(*) FROM detections
                         WHERE severity IN ('HIGH', 'CRITICAL'))
                            AS high_or_critical
                    """
                )
                row = cursor.fetchone()
                result = {
                    "events": int(row["events"]),
                    "detections": int(row["detections"]),
                    "actions": int(row["actions"]),
                    "high_or_critical": int(row["high_or_critical"]),
                }
            except (TypeError, ValueError) as exc:
                raise StorageSchemaError("DASHBOARD_STORE:READ_FAILED") from exc
            finally:
                if cursor is not None:
                    cursor.close()
            return result

    def recent(self, limit: int = 50) -> list[dict[str, Any]]:
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 200:
            raise ValueError("DASHBOARD_STORE:INVALID_LIMIT")
        with self._bounded_read():
            cursor: sqlite3.Cursor | None = None
            try:
                cursor = self._connection.execute(
                    """
                    SELECT detected_at, rule_id, severity, src_ip, message
                    FROM detections
                    ORDER BY detected_at DESC LIMIT ?
                    """,
                    (limit,),
                )
                rows = cursor.fetchall()
                result = [
                    {field: row[field] for field in self.EVENT_FIELDS}
                    for row in rows
                ]
            except KeyError as exc:
                raise StorageSchemaError("DASHBOARD_STORE:READ_FAILED") from exc
            finally:
                if cursor is not None:
                    cursor.close()
            return result

    def ingestion_runs(self, limit: int = 8, *, source: str | None = None) -> list[dict[str, Any]]:
        """Return bounded receipts, optionally qualified by one stored source."""

        if (
            isinstance(limit, bool)
            or not isinstance(limit, int)
            or not 1 <= limit <= 25
        ):
            raise ValueError("DASHBOARD_STORE:INVALID_LIMIT")
        if source is not None and (
            type(source) is not str or source not in {"sample", "jsonl", "scapy"}
        ):
            raise ValueError("DASHBOARD_STORE:INVALID_SOURCE")
        with self._bounded_read():
            cursor: sqlite3.Cursor | None = None
            try:
                query = """
                    SELECT id, started_at, finished_at, source, status,
                           processed_count, detection_count, action_count,
                           receipt_version, failure_code, termination_reason
                    FROM ingestion_runs
                    """
                parameters: tuple[object, ...] = (limit,)
                if source is not None:
                    query += "WHERE source = ?\n"
                    parameters = (source, limit)
                query += "ORDER BY started_at DESC, id DESC LIMIT ?"
                cursor = self._connection.execute(query, parameters)
                rows = cursor.fetchall()
                result = [
                    {
                        "run_id": int(row["id"]),
                        "started_at": row["started_at"],
                        "finished_at": row["finished_at"],
                        "source": row["source"],
                        "status": row["status"],
                        "processed_count": int(row["processed_count"]),
                        "detection_count": int(row["detection_count"]),
                        "action_count": int(row["action_count"]),
                        "receipt_version": int(row["receipt_version"]),
                        "failure_code": row["failure_code"],
                        "termination_reason": row["termination_reason"],
                    }
                    for row in rows
                ]
            except (KeyError, TypeError, ValueError) as exc:
                raise StorageSchemaError("DASHBOARD_STORE:READ_FAILED") from exc
            finally:
                if cursor is not None:
                    cursor.close()
            return result
