"""Schema ownership and private opening for the Suricata durable store.

Public functions still only initialize or validate an explicitly selected
store.  The private writer context is reserved for the bounded durable consumer;
it never creates, migrates, repairs, purges, or exposes a generic write API.
"""

from __future__ import annotations

from contextlib import contextmanager
import errno
import os
from pathlib import Path
import sqlite3
import sys
import time
from typing import Any, Callable, Iterator

from .storage import (
    PRIVATE_DATABASE_MODE,
    StorageSchemaError,
    _absolute_database_path,
    _anchored_database_path,
    _connect_darwin_admitted_sqlite,
    _open_private_database,
    _open_private_directory,
    _path_matches_descriptor,
    _validate_connection_path,
    _validate_private_database_stat,
    _validate_schema,
    _validate_sqlite_sidecars,
)


SCHEMA_VERSION = 1
_STORE_PAGE_SIZE_BYTES = 4_096
_STORE_MAX_PAGES = 131_072
_STORE_MAX_BYTES = _STORE_PAGE_SIZE_BYTES * _STORE_MAX_PAGES
_SQLITE_HEADER_BYTES = 100
_WRITER_LOCK_POLL_SECONDS = 0.05

SCHEMA_STATEMENTS = (
    """CREATE TABLE consumer_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    engine TEXT NOT NULL CHECK(engine = 'suricata'),
    adapter_profile TEXT NOT NULL CHECK(adapter_profile = 'suricata-eve-alert-v1'),
    declared_version TEXT NOT NULL,
    version_basis TEXT NOT NULL CHECK(version_basis = 'operator_declared'),
    sensor_id TEXT NOT NULL,
    run_id TEXT NOT NULL,
    ruleset_id TEXT NOT NULL,
    ruleset_basis TEXT NOT NULL CHECK(ruleset_basis = 'operator_declared'),
    consumer_attempt_id TEXT NOT NULL UNIQUE,
    UNIQUE(id, consumer_attempt_id),
    UNIQUE(
        engine, adapter_profile, declared_version, version_basis,
        sensor_id, run_id, ruleset_id, ruleset_basis
    )
)""",
    """CREATE TABLE consumer_alerts (
    run_row_id INTEGER NOT NULL REFERENCES consumer_runs(id) ON DELETE CASCADE,
    source_record_index INTEGER NOT NULL CHECK(source_record_index >= 1),
    record_json TEXT NOT NULL,
    PRIMARY KEY (run_row_id, source_record_index)
)""",
    """CREATE TABLE consumer_receipts (
    run_row_id INTEGER PRIMARY KEY,
    consumer_attempt_id TEXT NOT NULL UNIQUE,
    receipt_json TEXT NOT NULL,
    FOREIGN KEY (run_row_id, consumer_attempt_id)
        REFERENCES consumer_runs(id, consumer_attempt_id) ON DELETE CASCADE
)""",
    "CREATE INDEX idx_consumer_runs_run_id ON consumer_runs(run_id)",
)

_TABLE_COLUMNS = {
    "consumer_runs": (
        ("id", "INTEGER", 0, 1),
        ("engine", "TEXT", 1, 0),
        ("adapter_profile", "TEXT", 1, 0),
        ("declared_version", "TEXT", 1, 0),
        ("version_basis", "TEXT", 1, 0),
        ("sensor_id", "TEXT", 1, 0),
        ("run_id", "TEXT", 1, 0),
        ("ruleset_id", "TEXT", 1, 0),
        ("ruleset_basis", "TEXT", 1, 0),
        ("consumer_attempt_id", "TEXT", 1, 0),
    ),
    "consumer_alerts": (
        ("run_row_id", "INTEGER", 1, 1),
        ("source_record_index", "INTEGER", 1, 2),
        ("record_json", "TEXT", 1, 0),
    ),
    "consumer_receipts": (
        ("run_row_id", "INTEGER", 0, 1),
        ("consumer_attempt_id", "TEXT", 1, 0),
        ("receipt_json", "TEXT", 1, 0),
    ),
}

_INDEX_COLUMNS = {
    "idx_consumer_runs_run_id": ("consumer_runs", ("run_id",)),
}

_FOREIGN_KEYS = {
    "consumer_runs": set(),
    "consumer_alerts": {
        ("consumer_runs", "run_row_id", "id", "CASCADE"),
    },
    "consumer_receipts": {
        ("consumer_runs", "run_row_id", "id", "CASCADE"),
        (
            "consumer_runs",
            "consumer_attempt_id",
            "consumer_attempt_id",
            "CASCADE",
        ),
    },
}

_UNIQUE_INDEXES = {
    "consumer_runs": {
        ("u", ("consumer_attempt_id",)),
        ("u", ("id", "consumer_attempt_id")),
        (
            "u",
            (
                "engine",
                "adapter_profile",
                "declared_version",
                "version_basis",
                "sensor_id",
                "run_id",
                "ruleset_id",
                "ruleset_basis",
            ),
        ),
    },
    "consumer_alerts": {
        ("pk", ("run_row_id", "source_record_index")),
    },
    "consumer_receipts": {
        ("u", ("consumer_attempt_id",)),
    },
}


class SuricataStoreError(ValueError):
    """The dedicated Suricata store is missing or incompatible."""


class _SuricataWriterHandle:
    """Descriptor-pinned existing-store connection for the consumer only."""

    def __init__(
        self,
        path: Path,
        connection: sqlite3.Connection,
        database_descriptor: int,
        directory_descriptor: int | None,
    ) -> None:
        self.path = path
        self.connection = connection
        self._database_descriptor = database_descriptor
        self._directory_descriptor = directory_descriptor

    def verify_identity(self) -> None:
        _assert_path_identity(
            self.path,
            self._database_descriptor,
            self._directory_descriptor,
        )


class _SuricataReaderHandle:
    """Descriptor-pinned query-only handle for exact evidence readback."""

    def __init__(
        self,
        path: Path,
        connection: sqlite3.Connection,
        database_descriptor: int,
        directory_descriptor: int | None,
    ) -> None:
        self.path = path
        self.connection = connection
        self._database_descriptor = database_descriptor
        self._directory_descriptor = directory_descriptor

    def verify_identity(self) -> None:
        _assert_path_identity(
            self.path,
            self._database_descriptor,
            self._directory_descriptor,
        )


def _set_sqlite_region_lock(database_descriptor: int, *, unlock: bool = False) -> bool:
    """Set or clear a nonblocking OFD read lock on SQLite's lock region.

    Returns False only when another process holds a conflicting SQLite write
    lock. Every other failure is a fixed unavailable-lock refusal.
    """

    try:
        import ctypes
        import fcntl
    except ImportError as exc:
        raise SuricataStoreError(
            "SURICATA_STORE:SNAPSHOT_LOCK_UNAVAILABLE"
        ) from exc
    if sys.platform == "darwin":
        return _set_darwin_sqlite_region_lock(database_descriptor, unlock)
    # Linux defines F_OFD_SETLK as 37. Python exposed the name only in newer
    # runtimes, so retain the kernel ABI value for supported older CPython.
    command = getattr(fcntl, "F_OFD_SETLK", 37)

    class _Flock(ctypes.Structure):
        _fields_ = (
            ("l_type", ctypes.c_short),
            ("l_whence", ctypes.c_short),
            ("l_start", ctypes.c_longlong),
            ("l_len", ctypes.c_longlong),
            ("l_pid", ctypes.c_int),
        )

    # SQLite's POSIX VFS reserves these 512 bytes for PENDING, RESERVED, and
    # SHARED locks. A read lock over the whole region remains compatible with
    # readers and conflicts with every writer, including journal-mode changes.
    lock = _Flock(
        fcntl.F_UNLCK if unlock else fcntl.F_RDLCK,
        os.SEEK_SET,
        0x40000000,
        512,
        0,
    )
    libc = ctypes.CDLL(None, use_errno=True)
    libc.fcntl.restype = ctypes.c_int
    if libc.fcntl(database_descriptor, command, ctypes.byref(lock)) == 0:
        return True
    if not unlock and ctypes.get_errno() in (errno.EACCES, errno.EAGAIN):
        return False
    raise SuricataStoreError("SURICATA_STORE:SNAPSHOT_LOCK_UNAVAILABLE")


def _set_darwin_sqlite_region_lock(database_descriptor: int, unlock: bool) -> bool:
    """Darwin form of the OFD read lock on SQLite's lock region.

    Darwin's ``struct flock`` orders its fields differently from Linux's, and
    on arm64 a variadic ``fcntl()`` takes its argument on the stack, which a
    ctypes call does not do. Python's ``fcntl`` module makes the call itself,
    with the structure packed in Darwin's layout. Darwin OFD locks conflict
    with SQLite's own POSIX locks, from this process too, like Linux's.
    """

    import fcntl
    import struct

    command = getattr(fcntl, "F_OFD_SETLK", None)
    if command is None:
        raise SuricataStoreError("SURICATA_STORE:SNAPSHOT_LOCK_UNAVAILABLE")
    # l_start, l_len, l_pid, l_type, l_whence: the same region as on Linux.
    lock = struct.pack(
        "qqihh",
        0x40000000,
        512,
        0,
        fcntl.F_UNLCK if unlock else fcntl.F_RDLCK,
        os.SEEK_SET,
    )
    try:
        fcntl.fcntl(database_descriptor, command, lock)
    except OSError as exc:
        if not unlock and exc.errno in (errno.EACCES, errno.EAGAIN):
            return False
        raise SuricataStoreError(
            "SURICATA_STORE:SNAPSHOT_LOCK_UNAVAILABLE"
        ) from exc
    except (OverflowError, TypeError, ValueError) as exc:
        # fcntl refuses a descriptor it cannot pass before any system call.
        raise SuricataStoreError(
            "SURICATA_STORE:SNAPSHOT_LOCK_UNAVAILABLE"
        ) from exc
    return True


def _lock_suricata_read_snapshot(database_descriptor: int) -> None:
    """Hold an OFD read lock across SQLite's complete locking region."""

    if not _set_sqlite_region_lock(database_descriptor):
        raise SuricataStoreError("SURICATA_STORE:SNAPSHOT_LOCKED")


def _await_writer_quiescence(
    database_descriptor: int,
    remaining_milliseconds: Callable[[], int] | None,
) -> None:
    """Wait, within the caller's budget, until no other SQLite writer is active.

    It returns holding the OFD read lock, which keeps any writer from starting,
    so a rollback journal seen under it is a hot journal rather than another
    consumer's in-flight commit. Without a budget there is no wait.
    """

    while not _set_sqlite_region_lock(database_descriptor):
        remaining = (
            remaining_milliseconds() if remaining_milliseconds is not None else 0
        )
        if remaining <= 0:
            raise SuricataStoreError("SURICATA_STORE:LOCK_WAIT_TIMEOUT")
        time.sleep(min(_WRITER_LOCK_POLL_SECONDS, remaining / 1_000))


def _require_rollback_store_header(database_descriptor: int) -> None:
    """Refuse persistent WAL, a foreign page size, or an oversized file.

    This reads the pinned descriptor before SQLite opens the file, so a refused
    store is never opened through SQLite and no ``-wal``/``-shm`` is created.
    """

    try:
        header = os.pread(database_descriptor, _SQLITE_HEADER_BYTES, 0)
        size = os.fstat(database_descriptor).st_size
    except OSError as exc:
        raise SuricataStoreError("SURICATA_STORE:HEADER_READ_FAILED") from exc
    if (
        len(header) != _SQLITE_HEADER_BYTES
        or header[:16] != b"SQLite format 3\x00"
        or header[18:20] != b"\x01\x01"
    ):
        raise SuricataStoreError("SURICATA_STORE:ROLLBACK_JOURNAL_REQUIRED")
    if int.from_bytes(header[16:18], "big") != _STORE_PAGE_SIZE_BYTES:
        raise SuricataStoreError("SURICATA_STORE:INCOMPATIBLE_PAGE_SIZE")
    # SQLite trusts the in-header page count only while its validity counter
    # matches the change counter; otherwise it derives the count from size.
    header_pages_valid = header[92:96] == header[24:28]
    if size > _STORE_MAX_BYTES or (
        header_pages_valid
        and int.from_bytes(header[28:32], "big") > _STORE_MAX_PAGES
    ):
        raise SuricataStoreError("SURICATA_STORE:CAPACITY_EXCEEDED")


def _connect_store(
    database_path: Path,
    database_descriptor: int,
    directory_descriptor: int | None,
    parameters: str,
    **kwargs: Any,
) -> tuple[sqlite3.Connection, Path]:
    """Connect SQLite to the admitted store file.

    Returns the connection and the pathname that PRAGMA database_list must
    report, for _validate_connection_path. Linux opens the descriptor path.
    Darwin SQLite cannot create the rollback journal or coordinate WAL through
    /dev/fd/N, so it opens the canonical pathname and proves the inode.
    """

    if sys.platform == "darwin":
        return _connect_darwin_admitted_sqlite(
            database_path,
            database_descriptor,
            directory_descriptor,
            parameters,
            "SURICATA_STORE",
            **kwargs,
        )
    sqlite_path = _anchored_database_path(
        database_descriptor, database_path, "SURICATA_STORE"
    )
    connection = sqlite3.connect(
        f"{sqlite_path.as_uri()}?{parameters}", uri=True, **kwargs
    )
    return connection, database_path


@contextmanager
def _open_suricata_store_reader(
    path: str | Path,
    *,
    progress_handler: Callable[[], int] | None = None,
    remaining_milliseconds: Callable[[], int] | None = None,
    require_sidecar_free: bool = False,
) -> Iterator[_SuricataReaderHandle]:
    """Open one existing exact v1 store read-only without repair or creation."""

    directory_descriptor: int | None = None
    database_descriptor: int | None = None
    connection: sqlite3.Connection | None = None
    try:
        try:
            database_path = _absolute_database_path(path, "SURICATA_STORE")
            directory_descriptor = _open_private_directory(
                database_path.parent, create=False, prefix="SURICATA_STORE"
            )
            _assert_path_identity(database_path, None, directory_descriptor)
            database_descriptor, created = _open_private_database(
                database_path,
                directory_descriptor,
                writable=False,
                create=False,
                prefix="SURICATA_STORE",
                normalize_writable_mode=False,
                # Read and OFD-locked below, so it cannot be O_PATH.
                identity_only=False,
            )
            if created:
                raise SuricataStoreError("SURICATA_STORE:UNEXPECTED_CREATION")
            _assert_path_identity(
                database_path, database_descriptor, directory_descriptor
            )
            if require_sidecar_free:
                _lock_suricata_read_snapshot(database_descriptor)
            sidecars = _validate_sqlite_sidecars(
                database_path,
                directory_descriptor,
                writable=False,
                prefix="SURICATA_STORE",
            )
            if require_sidecar_free and sidecars:
                raise SuricataStoreError("SURICATA_STORE:ACTIVE_SIDECAR_REFUSED")
            if ("-wal" in sidecars) != ("-shm" in sidecars):
                raise SuricataStoreError("SURICATA_STORE:INCOMPLETE_WAL_STATE")
            if "-journal" in sidecars:
                raise SuricataStoreError("SURICATA_STORE:ACTIVE_JOURNAL_REFUSED")
            if require_sidecar_free:
                _require_rollback_store_header(database_descriptor)
            timeout_ms = (
                remaining_milliseconds()
                if remaining_milliseconds is not None
                else 10_000
            )
            connection, reported_path = _connect_store(
                database_path,
                database_descriptor,
                directory_descriptor,
                "mode=ro&cache=private",
                timeout=timeout_ms / 1_000,
                isolation_level=None,
            )
            connection.execute("PRAGMA query_only=ON")
            if connection.execute("PRAGMA query_only").fetchone() != (1,):
                raise SuricataStoreError("SURICATA_STORE:QUERY_ONLY_DISABLED")
            if remaining_milliseconds is not None:
                timeout_ms = remaining_milliseconds()
            connection.execute(f"PRAGMA busy_timeout={timeout_ms}")
            if connection.execute("PRAGMA busy_timeout").fetchone() != (timeout_ms,):
                raise SuricataStoreError("SURICATA_STORE:BUSY_TIMEOUT_FAILED")
            if progress_handler is not None:
                connection.set_progress_handler(progress_handler, 1_000)
            _validate_connection_path(connection, reported_path, "SURICATA_STORE")
            _assert_path_identity(
                database_path, database_descriptor, directory_descriptor
            )
            connection.execute("PRAGMA foreign_keys=ON")
            if connection.execute("PRAGMA foreign_keys").fetchone() != (1,):
                raise SuricataStoreError("SURICATA_STORE:FOREIGN_KEYS_DISABLED")
            page_size = int(connection.execute("PRAGMA page_size").fetchone()[0])
            if page_size != _STORE_PAGE_SIZE_BYTES:
                raise SuricataStoreError("SURICATA_STORE:INCOMPATIBLE_PAGE_SIZE")
            page_count = int(connection.execute("PRAGMA page_count").fetchone()[0])
            if not 0 <= page_count <= _STORE_MAX_PAGES:
                raise SuricataStoreError("SURICATA_STORE:CAPACITY_EXCEEDED")
            _validate_current(connection)
            handle = _SuricataReaderHandle(
                database_path,
                connection,
                database_descriptor,
                directory_descriptor,
            )
            handle.verify_identity()
        except SuricataStoreError:
            raise
        except StorageSchemaError as exc:
            raise SuricataStoreError(str(exc)) from exc
        except (OSError, sqlite3.Error, ValueError) as exc:
            raise SuricataStoreError("SURICATA_STORE:READER_OPEN_FAILED") from exc
        yield handle
    finally:
        if connection is not None:
            try:
                connection.set_progress_handler(None, 0)
            except sqlite3.Error:
                pass
            try:
                connection.close()
            except sqlite3.Error:
                pass
        _close_descriptor(database_descriptor)
        _close_descriptor(directory_descriptor)


@contextmanager
def _open_suricata_store_writer(
    path: str | Path,
    *,
    progress_handler: Callable[[], int] | None = None,
    remaining_milliseconds: Callable[[], int] | None = None,
) -> Iterator[_SuricataWriterHandle]:
    """Open one existing exact v1 store without creation or migration.

    Another active writer is waited out only within ``remaining_milliseconds``;
    a rollback journal left while no writer holds the lock is a hot journal
    and still requires recovery.
    """

    directory_descriptor: int | None = None
    database_descriptor: int | None = None
    connection: sqlite3.Connection | None = None
    try:
        try:
            database_path = _absolute_database_path(path, "SURICATA_STORE")
            directory_descriptor = _open_private_directory(
                database_path.parent, create=False, prefix="SURICATA_STORE"
            )
            _assert_path_identity(database_path, None, directory_descriptor)
            database_descriptor, created = _open_private_database(
                database_path,
                directory_descriptor,
                writable=True,
                create=False,
                prefix="SURICATA_STORE",
                normalize_writable_mode=False,
                # Read and OFD-locked below, so it cannot be O_PATH.
                identity_only=False,
            )
            if created:
                raise SuricataStoreError("SURICATA_STORE:UNEXPECTED_CREATION")
            _assert_path_identity(
                database_path, database_descriptor, directory_descriptor
            )
            _await_writer_quiescence(database_descriptor, remaining_milliseconds)
            try:
                if _validate_sqlite_sidecars(
                    database_path,
                    directory_descriptor,
                    writable=False,
                    prefix="SURICATA_STORE",
                ):
                    raise SuricataStoreError("SURICATA_STORE:RECOVERY_REQUIRED")
                _require_rollback_store_header(database_descriptor)
            finally:
                # SQLite's own write locks on this file conflict with the probe.
                _set_sqlite_region_lock(database_descriptor, unlock=True)
            connection, reported_path = _connect_store(
                database_path,
                database_descriptor,
                directory_descriptor,
                "mode=rw&cache=private",
                timeout=0,
                isolation_level=None,
            )
            connection.execute("PRAGMA busy_timeout=0")
            _validate_connection_path(connection, reported_path, "SURICATA_STORE")
            _assert_path_identity(
                database_path, database_descriptor, directory_descriptor
            )
            connection.execute("PRAGMA foreign_keys=ON")
            if connection.execute("PRAGMA foreign_keys").fetchone() != (1,):
                raise SuricataStoreError("SURICATA_STORE:FOREIGN_KEYS_DISABLED")
            if progress_handler is not None:
                connection.set_progress_handler(progress_handler, 1_000)
            page_size = int(connection.execute("PRAGMA page_size").fetchone()[0])
            if page_size != _STORE_PAGE_SIZE_BYTES:
                raise SuricataStoreError("SURICATA_STORE:INCOMPATIBLE_PAGE_SIZE")
            max_pages = int(connection.execute(
                f"PRAGMA max_page_count={_STORE_MAX_PAGES}"
            ).fetchone()[0])
            page_count = int(connection.execute("PRAGMA page_count").fetchone()[0])
            if (
                max_pages != _STORE_MAX_PAGES
                or not 0 <= page_count <= _STORE_MAX_PAGES
            ):
                raise SuricataStoreError("SURICATA_STORE:CAPACITY_EXCEEDED")
            _validate_current(connection)
            handle = _SuricataWriterHandle(
                database_path,
                connection,
                database_descriptor,
                directory_descriptor,
            )
            handle.verify_identity()
        except SuricataStoreError:
            raise
        except StorageSchemaError as exc:
            raise SuricataStoreError(str(exc)) from exc
        except (OSError, sqlite3.Error, ValueError) as exc:
            raise SuricataStoreError("SURICATA_STORE:WRITER_OPEN_FAILED") from exc
        yield handle
    finally:
        if connection is not None:
            try:
                connection.set_progress_handler(None, 0)
            except sqlite3.Error:
                pass
            if connection.in_transaction:
                try:
                    connection.rollback()
                except sqlite3.Error:
                    pass
            try:
                connection.close()
            except sqlite3.Error:
                pass
        _close_descriptor(database_descriptor)
        _close_descriptor(directory_descriptor)


def _close_descriptor(descriptor: int | None) -> None:
    if descriptor is not None:
        try:
            os.close(descriptor)
        except OSError:
            pass


def _create_private_database(
    path: Path, directory_descriptor: int | None
) -> int:
    """Create a new database leaf exclusively without touching an existing file."""

    flags = os.O_RDWR | os.O_CREAT | os.O_EXCL
    flags |= getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_NONBLOCK", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    target: str | Path = path.name if directory_descriptor is not None else path
    kwargs = (
        {"dir_fd": directory_descriptor}
        if directory_descriptor is not None
        else {}
    )
    try:
        descriptor = os.open(target, flags, PRIVATE_DATABASE_MODE, **kwargs)
    except FileExistsError as exc:
        raise SuricataStoreError("SURICATA_STORE:EXISTING_DATABASE") from exc
    try:
        if os.name == "posix":
            os.fchmod(descriptor, PRIVATE_DATABASE_MODE)
        _validate_private_database_stat(
            os.fstat(descriptor), writable=False, prefix="SURICATA_STORE"
        )
        return descriptor
    except Exception:
        _discard_created_database(path, descriptor, directory_descriptor)
        _close_descriptor(descriptor)
        raise


def _assert_path_identity(
    path: Path,
    database_descriptor: int | None,
    directory_descriptor: int | None,
) -> None:
    if database_descriptor is not None and not _path_matches_descriptor(
        path, database_descriptor
    ):
        raise SuricataStoreError("SURICATA_STORE:DATABASE_CHANGED")
    if directory_descriptor is not None and not _path_matches_descriptor(
        path.parent, directory_descriptor
    ):
        raise SuricataStoreError("SURICATA_STORE:DIRECTORY_CHANGED")


def _validate_current(connection: sqlite3.Connection) -> None:
    version = int(connection.execute("PRAGMA user_version").fetchone()[0])
    if version != SCHEMA_VERSION:
        raise SuricataStoreError("SURICATA_STORE:INCOMPATIBLE_VERSION")
    try:
        _validate_schema(
            connection,
            _TABLE_COLUMNS,
            _INDEX_COLUMNS,
            _FOREIGN_KEYS,
            _UNIQUE_INDEXES,
            SCHEMA_STATEMENTS,
        )
    except ValueError as exc:
        raise SuricataStoreError("SURICATA_STORE:INCOMPATIBLE_SCHEMA") from exc
    if connection.execute("PRAGMA foreign_key_check").fetchone() is not None:
        raise SuricataStoreError("SURICATA_STORE:INCOMPATIBLE_DATA")
    if connection.execute("PRAGMA quick_check").fetchone()[0] != "ok":
        raise SuricataStoreError("SURICATA_STORE:INTEGRITY_CHECK_FAILED")


def _discard_created_database(
    path: Path,
    descriptor: int | None,
    directory_descriptor: int | None,
) -> None:
    if descriptor is None or not _path_matches_descriptor(path, descriptor):
        return
    try:
        if directory_descriptor is None:
            path.unlink()
        else:
            os.unlink(path.name, dir_fd=directory_descriptor)
    except OSError:
        pass


def _refuse_orphaned_sidecars(
    path: Path, directory_descriptor: int | None
) -> None:
    sidecars = _validate_sqlite_sidecars(
        path,
        directory_descriptor,
        writable=False,
        prefix="SURICATA_STORE",
    )
    if sidecars:
        raise SuricataStoreError("SURICATA_STORE:ORPHANED_SIDECAR_REFUSED")


def initialize_suricata_store(path: str | Path) -> dict[str, object]:
    """Explicitly create the exact v1 store; never open an existing database."""

    directory_descriptor: int | None = None
    database_descriptor: int | None = None
    connection: sqlite3.Connection | None = None
    created = False
    try:
        database_path = _absolute_database_path(path, "SURICATA_STORE")
        directory_descriptor = _open_private_directory(
            database_path.parent, create=True, prefix="SURICATA_STORE"
        )
        _assert_path_identity(database_path, None, directory_descriptor)
        database_descriptor = _create_private_database(
            database_path, directory_descriptor
        )
        created = True
        _assert_path_identity(
            database_path, database_descriptor, directory_descriptor
        )
        _refuse_orphaned_sidecars(database_path, directory_descriptor)
        connection, reported_path = _connect_store(
            database_path,
            database_descriptor,
            directory_descriptor,
            "mode=rw&cache=private",
            timeout=10,
            isolation_level=None,
        )
        _validate_connection_path(connection, reported_path, "SURICATA_STORE")
        _assert_path_identity(
            database_path, database_descriptor, directory_descriptor
        )
        _refuse_orphaned_sidecars(database_path, directory_descriptor)
        connection.execute("PRAGMA foreign_keys=ON")
        # Do not rely on SQLite's compile-time default for the fixed v1 page.
        connection.execute(f"PRAGMA page_size={_STORE_PAGE_SIZE_BYTES}")
        connection.execute("BEGIN IMMEDIATE")
        for statement in SCHEMA_STATEMENTS:
            connection.execute(statement)
        connection.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
        _validate_current(connection)
        connection.commit()
        _refuse_orphaned_sidecars(database_path, directory_descriptor)
        _require_rollback_store_header(database_descriptor)
        _assert_path_identity(
            database_path, database_descriptor, directory_descriptor
        )
        os.fsync(database_descriptor)
        if directory_descriptor is not None:
            os.fsync(directory_descriptor)
        return {
            "status": "created",
            "schema_version": SCHEMA_VERSION,
            "tables": tuple(_TABLE_COLUMNS),
        }
    except (SuricataStoreError, StorageSchemaError) as exc:
        if connection is not None and connection.in_transaction:
            connection.rollback()
        if created:
            _discard_created_database(
                database_path, database_descriptor, directory_descriptor
            )
        if isinstance(exc, SuricataStoreError):
            raise
        raise SuricataStoreError(str(exc)) from exc
    except (OSError, sqlite3.Error, ValueError) as exc:
        if connection is not None and connection.in_transaction:
            connection.rollback()
        if created:
            _discard_created_database(
                database_path, database_descriptor, directory_descriptor
            )
        raise SuricataStoreError("SURICATA_STORE:INITIALIZATION_FAILED") from exc
    finally:
        if connection is not None:
            connection.close()
        _close_descriptor(database_descriptor)
        _close_descriptor(directory_descriptor)


def validate_suricata_store(path: str | Path) -> dict[str, object]:
    """Validate an existing store through a read-only, query-only connection.

    Coordination sidecars and a persistent-WAL header are refused before
    SQLite opens the file, so validation never creates ``-wal``/``-shm``.
    """

    directory_descriptor: int | None = None
    database_descriptor: int | None = None
    connection: sqlite3.Connection | None = None
    try:
        database_path = _absolute_database_path(path, "SURICATA_STORE")
        directory_descriptor = _open_private_directory(
            database_path.parent, create=False, prefix="SURICATA_STORE"
        )
        _assert_path_identity(database_path, None, directory_descriptor)
        database_descriptor, _ = _open_private_database(
            database_path,
            directory_descriptor,
            writable=False,
            create=False,
            prefix="SURICATA_STORE",
            # Its header is read below, so it cannot be O_PATH.
            identity_only=False,
        )
        _assert_path_identity(
            database_path, database_descriptor, directory_descriptor
        )
        sidecars = _validate_sqlite_sidecars(
            database_path,
            directory_descriptor,
            writable=False,
            prefix="SURICATA_STORE",
        )
        if "-journal" in sidecars:
            raise SuricataStoreError("SURICATA_STORE:ACTIVE_JOURNAL_REFUSED")
        if sidecars:
            raise SuricataStoreError("SURICATA_STORE:ACTIVE_SIDECAR_REFUSED")
        _require_rollback_store_header(database_descriptor)
        connection, reported_path = _connect_store(
            database_path,
            database_descriptor,
            directory_descriptor,
            "mode=ro&cache=private",
            timeout=10,
            isolation_level=None,
        )
        _validate_connection_path(connection, reported_path, "SURICATA_STORE")
        _assert_path_identity(
            database_path, database_descriptor, directory_descriptor
        )
        connection.execute("PRAGMA query_only=ON")
        _validate_current(connection)
        _assert_path_identity(
            database_path, database_descriptor, directory_descriptor
        )
        return {
            "status": "compatible",
            "schema_version": SCHEMA_VERSION,
            "tables": tuple(_TABLE_COLUMNS),
        }
    except SuricataStoreError:
        raise
    except StorageSchemaError as exc:
        raise SuricataStoreError(str(exc)) from exc
    except (OSError, sqlite3.Error, ValueError) as exc:
        raise SuricataStoreError("SURICATA_STORE:VALIDATION_FAILED") from exc
    finally:
        if connection is not None:
            connection.close()
        _close_descriptor(database_descriptor)
        _close_descriptor(directory_descriptor)


__all__ = [
    "SCHEMA_VERSION",
    "SuricataStoreError",
    "initialize_suricata_store",
    "validate_suricata_store",
]
