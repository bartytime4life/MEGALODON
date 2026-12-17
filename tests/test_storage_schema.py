"""SQLite schema identity and migration boundaries."""

from __future__ import annotations

from datetime import datetime, timezone
import os
from pathlib import Path
import sqlite3
import stat
import subprocess
import sys
import threading

import pytest
import megalodon.storage as storage_module

from megalodon.storage import (
    MIGRATION_BACKUP_SUFFIX,
    SCHEMA_V1_STATEMENTS,
    SCHEMA_V2_STATEMENTS,
    SCHEMA_V3_STATEMENTS,
    SCHEMA_VERSION,
    migrate_database,
    StorageSchemaError,
    Store,
)


APPLICATION_TABLES_V1 = {"events", "detections", "actions"}
APPLICATION_TABLES = {
    *APPLICATION_TABLES_V1,
    "ingestion_runs",
    "ingestion_run_events",
    "detection_actions",
}


def _application_tables(path) -> set[str]:
    with sqlite3.connect(path) as connection:
        return {
            str(row[0])
            for row in connection.execute(
                "SELECT name FROM sqlite_schema WHERE type = 'table'"
            )
            if row[0] in APPLICATION_TABLES
        }


def _create_v1(path, *, version: int = 1) -> None:
    with sqlite3.connect(path) as connection:
        for statement in SCHEMA_V1_STATEMENTS:
            connection.execute(statement)
        connection.execute(
            "INSERT INTO actions (created_at, action, target, status, reason, details_json) "
            "VALUES ('2026-01-01T00:00:00+00:00', 'test', '192.0.2.1', "
            "'not_attempted', 'legacy', '{}')"
        )
        connection.execute(f"PRAGMA user_version = {version}")
    if os.name == "posix":
        path.chmod(0o600)


def _create_v2(path) -> None:
    with sqlite3.connect(path) as connection:
        for statement in (*SCHEMA_V1_STATEMENTS, *SCHEMA_V2_STATEMENTS):
            connection.execute(statement)
        connection.execute("PRAGMA user_version = 2")
    if os.name == "posix":
        path.chmod(0o600)


def test_fresh_database_is_created_at_the_explicit_schema_version(tmp_path):
    path = tmp_path / "audit.db"

    with Store(path) as store:
        version = store.connection.execute("PRAGMA user_version").fetchone()[0]
        assert version == SCHEMA_VERSION
        assert store.connection.execute("PRAGMA foreign_key_check").fetchall() == []

    assert _application_tables(path) == APPLICATION_TABLES


@pytest.mark.parametrize("version", (0, 1))
def test_exact_legacy_database_requires_explicit_migration_without_mutation(
    tmp_path, version
):
    path = tmp_path / "audit.db"
    _create_v1(path, version=version)

    with pytest.raises(StorageSchemaError, match=r"^STORAGE_SCHEMA:MIGRATION_REQUIRED$"):
        Store(path)

    with sqlite3.connect(path) as connection:
        assert connection.execute("PRAGMA user_version").fetchone()[0] == version
        assert connection.execute("SELECT reason FROM actions").fetchone()[0] == "legacy"
    assert _application_tables(path) == APPLICATION_TABLES_V1


@pytest.mark.parametrize("version", (0, 1))
def test_explicit_migration_backs_up_and_preserves_the_v1_database(tmp_path, version):
    path = tmp_path / "audit.db"
    backup_path = path.with_name(path.name + MIGRATION_BACKUP_SUFFIX)
    _create_v1(path, version=version)

    receipt = migrate_database(path)

    assert receipt == {
        "status": "migrated",
        "from_version": version,
        "to_version": SCHEMA_VERSION,
        "backup": "created",
    }
    assert str(tmp_path) not in str(receipt)
    if os.name == "posix":
        assert stat.S_IMODE(backup_path.stat().st_mode) == 0o600
    with Store(path) as migrated:
        assert migrated.connection.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION
        assert migrated.connection.execute("SELECT reason FROM actions").fetchone()[0] == "legacy"
        assert migrated.connection.execute("SELECT COUNT(*) FROM ingestion_runs").fetchone()[0] == 0
        assert migrated.connection.execute(
            "SELECT COUNT(*) FROM ingestion_run_events"
        ).fetchone()[0] == 0
    with sqlite3.connect(backup_path) as backup:
        assert backup.execute("PRAGMA user_version").fetchone()[0] == version
        assert backup.execute("SELECT reason FROM actions").fetchone()[0] == "legacy"
        assert {
            row[0]
            for row in backup.execute("SELECT name FROM sqlite_schema WHERE type = 'table'")
            if row[0] in APPLICATION_TABLES
        } == APPLICATION_TABLES_V1


def test_current_database_migration_is_an_idempotent_no_op(tmp_path):
    path = tmp_path / "audit.db"
    with Store(path):
        pass

    assert migrate_database(path) == {
        "status": "already_current",
        "from_version": SCHEMA_VERSION,
        "to_version": SCHEMA_VERSION,
        "backup": None,
    }
    assert not path.with_name(path.name + MIGRATION_BACKUP_SUFFIX).exists()


def test_v2_migration_preserves_legacy_receipts_without_inventing_a_reason(tmp_path):
    path = tmp_path / "audit.db"
    backup_path = path.with_name(path.name + MIGRATION_BACKUP_SUFFIX)
    _create_v2(path)
    with sqlite3.connect(path) as connection:
        connection.execute(
            "INSERT INTO ingestion_runs VALUES "
            "(1, '2026-01-01T00:00:00+00:00', '2026-01-01T00:01:00+00:00', "
            "'sample', 'completed', 0, 0, NULL)"
        )
        connection.execute(
            "INSERT INTO ingestion_runs VALUES "
            "(2, '2026-01-02T00:00:00+00:00', NULL, "
            "'jsonl', 'running', 0, 0, NULL)"
        )

    assert migrate_database(path) == {
        "status": "migrated",
        "from_version": 2,
        "to_version": 3,
        "backup": "created",
    }

    with Store(path) as store:
        rows = store.connection.execute(
            "SELECT id, status, receipt_version, termination_reason, action_count "
            "FROM ingestion_runs ORDER BY id"
        ).fetchall()
        assert [tuple(row) for row in rows] == [
            (1, "completed", 2, None, 0),
            (2, "running", 2, None, 0),
        ]
        pending = store.pending_ingestion_reconciliation()
        assert [item["run_id"] for item in pending] == [2]
        assert pending[0]["receipt_version"] == 2
    with sqlite3.connect(backup_path) as backup:
        assert backup.execute("PRAGMA user_version").fetchone()[0] == 2
        assert backup.execute(
            "SELECT status FROM ingestion_runs ORDER BY id"
        ).fetchall() == [("completed",), ("running",)]


def test_invalid_v2_receipt_rolls_back_v3_migration_and_keeps_backup(tmp_path):
    path = tmp_path / "audit.db"
    backup_path = path.with_name(path.name + MIGRATION_BACKUP_SUFFIX)
    _create_v2(path)
    with sqlite3.connect(path) as connection:
        connection.execute(
            "INSERT INTO ingestion_runs VALUES "
            "(1, '2026-01-01T00:00:00+00:00', NULL, "
            "'sample', 'completed', 0, 0, NULL)"
        )

    with pytest.raises(
        StorageSchemaError, match=r"^STORAGE_MIGRATION:MIGRATION_FAILED$"
    ):
        migrate_database(path)

    assert backup_path.exists()
    with sqlite3.connect(path) as source:
        assert source.execute("PRAGMA user_version").fetchone()[0] == 2
        assert source.execute(
            "SELECT status, finished_at FROM ingestion_runs"
        ).fetchone() == ("completed", None)


def test_v3_schema_with_weakened_status_constraint_is_refused(tmp_path):
    path = tmp_path / "audit.db"
    with sqlite3.connect(path) as connection:
        for statement in (*SCHEMA_V1_STATEMENTS, *SCHEMA_V3_STATEMENTS):
            connection.execute(
                statement.replace(
                    "'running', 'completed', 'incomplete', 'failed',",
                    "'running', 'completed', 'incomplete', 'failed', 'unknown',",
                )
            )
        connection.execute("PRAGMA user_version = 3")

    with pytest.raises(StorageSchemaError, match=r"^STORAGE_SCHEMA:INCOMPATIBLE$"):
        Store(path)


@pytest.mark.parametrize(
    "status,failure_code,reason",
    (
        ("completed", None, None),
        ("incomplete", None, None),
        ("failed", None, "interrupted"),
        ("failed", "INTERRUPTED", None),
        ("reconciliation_required", None, None),
    ),
)
def test_v3_receipt_matrix_rejects_missing_terminal_evidence(
    tmp_path, status, failure_code, reason
):
    with Store(tmp_path / "audit.db") as store:
        with pytest.raises(sqlite3.IntegrityError):
            store.connection.execute(
                """
                INSERT INTO ingestion_runs (
                    started_at, finished_at, source, status,
                    processed_count, detection_count, action_count,
                    receipt_version, failure_code, termination_reason
                ) VALUES (?, ?, 'sample', ?, 0, 0, 0, 3, ?, ?)
                """,
                (
                    "2026-01-01T00:00:00+00:00",
                    None
                    if status == "reconciliation_required"
                    else "2026-01-01T00:01:00+00:00",
                    status,
                    failure_code,
                    reason,
                ),
            )


def test_v3_run_event_link_preserves_retention_deletion(tmp_path):
    path = tmp_path / "audit.db"
    with Store(path) as store:
        store.connection.execute(
            "INSERT INTO ingestion_runs ("
            "id, started_at, finished_at, source, status, processed_count, "
            "detection_count, action_count, receipt_version, failure_code, "
            "termination_reason) VALUES "
            "(1, '2026-01-01T00:00:00+00:00', '2026-01-01T00:01:00+00:00', "
            "'sample', 'completed', 1, 0, 0, 3, NULL, 'source_exhausted')"
        )
        store.connection.execute(
            "INSERT INTO events (observed_at, src_ip, dst_ip, protocol, tcp_flags, "
            "byte_count, metadata_json) VALUES "
            "('2026-01-01T00:00:00+00:00', '192.0.2.1', '198.51.100.2', "
            "'TCP', '[]', 0, '{}')"
        )
        store.connection.execute(
            "INSERT INTO ingestion_run_events VALUES (1, 1)"
        )
        store.connection.commit()

        cutoff = datetime(2027, 1, 1, tzinfo=timezone.utc)
        preview = store.preview_purge(cutoff)
        receipt = store.purge_before(
            cutoff,
            batch_limit=preview["batch_limit"],
            preview_token=preview["preview_token"],
        )

        assert receipt["deleted"]["events"] == 1
        assert store.connection.execute(
            "SELECT COUNT(*) FROM ingestion_run_events"
        ).fetchone()[0] == 0
        assert store.connection.execute(
            "SELECT processed_count FROM ingestion_runs"
        ).fetchone()[0] == 1


def test_existing_backup_is_never_overwritten(tmp_path):
    path = tmp_path / "audit.db"
    backup_path = path.with_name(path.name + MIGRATION_BACKUP_SUFFIX)
    _create_v1(path)
    backup_path.write_bytes(b"operator-owned")

    with pytest.raises(StorageSchemaError, match=r"^STORAGE_MIGRATION:BACKUP_EXISTS$"):
        migrate_database(path)

    assert backup_path.read_bytes() == b"operator-owned"
    with sqlite3.connect(path) as connection:
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 1


def test_migration_refuses_missing_and_symlink_sources(tmp_path):
    with pytest.raises(StorageSchemaError, match=r"^STORAGE_MIGRATION:NO_DATABASE$"):
        migrate_database(tmp_path / "missing.db")

    path = tmp_path / "audit.db"
    alias = tmp_path / "alias.db"
    _create_v1(path)
    try:
        alias.symlink_to(path)
    except OSError:
        pytest.skip("symlink creation is unavailable in this environment")

    with pytest.raises(StorageSchemaError, match=r"^STORAGE_MIGRATION:SYMLINK_REFUSED$"):
        migrate_database(alias)
    assert not alias.with_name(alias.name + MIGRATION_BACKUP_SUFFIX).exists()


@pytest.mark.parametrize(
    "extra_sql",
    (
        "CREATE TABLE extension_data (value TEXT)",
        "CREATE INDEX extension_events_protocol ON events(protocol)",
        "CREATE TRIGGER extension_event_insert AFTER INSERT ON events BEGIN SELECT 1; END",
        "CREATE VIEW extension_events AS SELECT id FROM events",
        "CREATE TABLE ingestion_runs (id INTEGER PRIMARY KEY)",
    ),
)
def test_migration_refuses_unexpected_schema_objects_before_backup(
    tmp_path, extra_sql
):
    path = tmp_path / "audit.db"
    backup_path = path.with_name(path.name + MIGRATION_BACKUP_SUFFIX)
    _create_v1(path)
    with sqlite3.connect(path) as connection:
        connection.execute(extra_sql)

    with pytest.raises(StorageSchemaError, match=r"^STORAGE_SCHEMA:INCOMPATIBLE$"):
        migrate_database(path)

    assert not backup_path.exists()
    with sqlite3.connect(path) as connection:
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 1
        assert connection.execute("SELECT reason FROM actions").fetchone()[0] == "legacy"


def test_v2_schema_without_event_id_uniqueness_is_refused(tmp_path):
    path = tmp_path / "audit.db"
    with sqlite3.connect(path) as connection:
        for statement in SCHEMA_V1_STATEMENTS:
            connection.execute(statement)
        for statement in SCHEMA_V2_STATEMENTS:
            connection.execute(
                statement.replace(
                    "event_id INTEGER NOT NULL UNIQUE", "event_id INTEGER NOT NULL"
                )
            )
        connection.execute("PRAGMA user_version = 2")

    with pytest.raises(StorageSchemaError, match=r"^STORAGE_SCHEMA:INCOMPATIBLE$"):
        Store(path)


def test_v1_schema_with_added_check_constraint_is_refused_before_backup(tmp_path):
    path = tmp_path / "audit.db"
    backup_path = path.with_name(path.name + MIGRATION_BACKUP_SUFFIX)
    with sqlite3.connect(path) as connection:
        for statement in SCHEMA_V1_STATEMENTS:
            connection.execute(
                statement.replace(
                    "byte_count INTEGER NOT NULL,",
                    "byte_count INTEGER NOT NULL CHECK(byte_count = 0),",
                )
            )
        connection.execute("PRAGMA user_version = 1")

    if os.name == "posix":
        path.chmod(0o600)

    with pytest.raises(StorageSchemaError, match=r"^STORAGE_SCHEMA:INCOMPATIBLE$"):
        migrate_database(path)

    assert not backup_path.exists()
    with sqlite3.connect(path) as connection:
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 1


def test_failed_backup_validation_closes_descriptor_before_cleanup(
    tmp_path, monkeypatch
):
    path = tmp_path / "audit.db"
    backup_path = path.with_name(path.name + MIGRATION_BACKUP_SUFFIX)
    _create_v1(path)
    original_open = storage_module._open_regular_file
    original_validate = storage_module._validate_schema
    original_unlink = type(backup_path).unlink
    backup_descriptors = []
    validations = 0

    def tracked_open(candidate, flags, mode=None):
        descriptor = original_open(candidate, flags, mode)
        if candidate == backup_path:
            backup_descriptors.append(descriptor)
        return descriptor

    def fail_backup_validation(*args, **kwargs):
        nonlocal validations
        validations += 1
        if validations == 2:
            raise StorageSchemaError("STORAGE_MIGRATION:BACKUP_INVALID")
        return original_validate(*args, **kwargs)

    def assert_closed_before_unlink(candidate, *args, **kwargs):
        with pytest.raises(OSError):
            os.fstat(backup_descriptors[-1])
        return original_unlink(candidate, *args, **kwargs)

    monkeypatch.setattr(storage_module, "_open_regular_file", tracked_open)
    monkeypatch.setattr(storage_module, "_validate_schema", fail_backup_validation)
    monkeypatch.setattr(type(backup_path), "unlink", assert_closed_before_unlink)

    with pytest.raises(
        StorageSchemaError, match=r"^STORAGE_MIGRATION:BACKUP_INVALID$"
    ):
        migrate_database(path)

    assert backup_descriptors
    assert not backup_path.exists()


def test_backup_creation_error_is_classified_as_backup_failure(
    tmp_path, monkeypatch
):
    path = tmp_path / "audit.db"
    backup_path = path.with_name(path.name + MIGRATION_BACKUP_SUFFIX)
    _create_v1(path)
    original_open = storage_module._open_regular_file

    def fail_backup_open(candidate, flags, mode=None):
        if candidate == backup_path:
            raise OSError("sensitive backup path detail")
        return original_open(candidate, flags, mode)

    monkeypatch.setattr(storage_module, "_open_regular_file", fail_backup_open)

    with pytest.raises(
        StorageSchemaError, match=r"^STORAGE_MIGRATION:BACKUP_FAILED$"
    ) as raised:
        migrate_database(path)

    assert "sensitive backup path detail" not in str(raised.value)
    assert not backup_path.exists()


def test_source_open_error_is_translated_to_fixed_migration_error(
    tmp_path, monkeypatch
):
    path = tmp_path / "audit.db"
    _create_v1(path)

    def fail_connect(*_args, **_kwargs):
        raise sqlite3.OperationalError("sensitive source path detail")

    monkeypatch.setattr(sqlite3, "connect", fail_connect)

    with pytest.raises(
        StorageSchemaError, match=r"^STORAGE_MIGRATION:SOURCE_OPEN_FAILED$"
    ) as raised:
        migrate_database(path)
    assert "sensitive source path detail" not in str(raised.value)


@pytest.mark.skipif(
    os.name != "posix" or not os.path.exists("/proc/self/fd"),
    reason="stable descriptor database paths require procfs",
)
def test_replaced_backup_path_cannot_redirect_sqlite_backup(tmp_path, monkeypatch):
    path = tmp_path / "audit.db"
    backup_path = path.with_name(path.name + MIGRATION_BACKUP_SUFFIX)
    victim = tmp_path / "victim.db"
    _create_v1(path)
    victim.write_bytes(b"operator-owned")
    original_connect = sqlite3.connect
    calls = 0

    def replace_before_backup_connect(database, *args, **kwargs):
        nonlocal calls
        calls += 1
        if calls == 2:
            backup_path.unlink()
            backup_path.symlink_to(victim)
        return original_connect(database, *args, **kwargs)

    monkeypatch.setattr(sqlite3, "connect", replace_before_backup_connect)

    with pytest.raises(
        StorageSchemaError, match=r"^STORAGE_MIGRATION:BACKUP_CHANGED$"
    ):
        migrate_database(path)

    assert victim.read_bytes() == b"operator-owned"
    assert backup_path.is_symlink()
    with original_connect(path) as connection:
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 1


def test_migration_refuses_non_private_posix_directory(tmp_path):
    if os.name != "posix":
        pytest.skip("POSIX directory permissions are unavailable")
    shared = tmp_path / "shared"
    shared.mkdir(mode=0o777)
    shared.chmod(0o777)
    path = shared / "audit.db"
    _create_v1(path)

    with pytest.raises(
        StorageSchemaError, match=r"^STORAGE_MIGRATION:UNSAFE_DIRECTORY$"
    ):
        migrate_database(path)

    assert not path.with_name(path.name + MIGRATION_BACKUP_SUFFIX).exists()
    with sqlite3.connect(path) as connection:
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 1


def test_partial_unversioned_schema_is_refused_without_completion(tmp_path):
    path = tmp_path / "audit.db"
    with sqlite3.connect(path) as connection:
        connection.execute("CREATE TABLE events (id INTEGER PRIMARY KEY)")

    with pytest.raises(StorageSchemaError, match=r"^STORAGE_SCHEMA:INCOMPATIBLE$"):
        Store(path)

    assert _application_tables(path) == {"events"}
    with sqlite3.connect(path) as connection:
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 0


def test_versioned_schema_with_missing_index_is_refused(tmp_path):
    path = tmp_path / "audit.db"
    with Store(path) as store:
        store.connection.execute("DROP INDEX idx_events_src_ip")
        store.connection.commit()

    with pytest.raises(StorageSchemaError, match=r"^STORAGE_SCHEMA:INCOMPATIBLE$"):
        Store(path)

    with sqlite3.connect(path) as connection:
        indexes = {
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_schema WHERE type = 'index'"
            )
        }
        assert "idx_events_src_ip" not in indexes


def test_future_schema_is_refused_before_journal_or_table_mutation(tmp_path):
    path = tmp_path / "audit.db"
    with sqlite3.connect(path) as connection:
        connection.execute("CREATE TABLE future_marker (value TEXT NOT NULL)")
        connection.execute(f"PRAGMA user_version = {SCHEMA_VERSION + 1}")

    with pytest.raises(StorageSchemaError, match=r"^STORAGE_SCHEMA:FUTURE_VERSION$"):
        Store(path)

    assert _application_tables(path) == set()
    with sqlite3.connect(path) as connection:
        assert connection.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION + 1
        assert connection.execute("PRAGMA journal_mode").fetchone()[0] == "delete"
        assert connection.execute("SELECT COUNT(*) FROM future_marker").fetchone()[0] == 0


def test_nonempty_unversioned_schema_is_refused_without_mutation(tmp_path):
    path = tmp_path / "audit.db"
    with sqlite3.connect(path) as connection:
        connection.execute("CREATE TABLE sentinel (observed_at TEXT)")
        connection.execute(
            "CREATE INDEX idx_events_observed_at ON sentinel(observed_at)"
        )

    with pytest.raises(StorageSchemaError, match=r"^STORAGE_SCHEMA:INCOMPATIBLE$"):
        Store(path)

    assert _application_tables(path) == set()
    with sqlite3.connect(path) as connection:
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 0
        assert connection.execute(
            "SELECT COUNT(*) FROM sqlite_schema WHERE name = 'sentinel'"
        ).fetchone()[0] == 1


def test_concurrent_creators_of_new_database_both_open(tmp_path, monkeypatch):
    # Force the window: each opener waits, after inspecting the schema, until
    # the other has inspected it too (or a short timeout passes because the
    # other is held behind the first one's write lock).
    path = tmp_path / "audit.db"
    barrier = threading.Barrier(2)
    real_schema_objects = storage_module._schema_objects

    def synchronized_schema_objects(connection):
        objects = real_schema_objects(connection)
        try:
            barrier.wait(timeout=1)
        except threading.BrokenBarrierError:
            pass
        return objects

    monkeypatch.setattr(
        storage_module, "_schema_objects", synchronized_schema_objects
    )
    results = {}

    def open_store(name):
        try:
            with Store(path) as store:
                results[name] = store.summary()["events"]
        except Exception as exc:
            results[name] = f"{exc} ({exc.__cause__!r})"

    threads = [threading.Thread(target=open_store, args=(name,)) for name in "AB"]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert results == {"A": 0, "B": 0}
    assert _application_tables(path) == APPLICATION_TABLES
    with sqlite3.connect(path) as connection:
        assert connection.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION


_CONCURRENT_OPENER = """
import os, sys, time
from megalodon.storage import Store
database, go = sys.argv[1], sys.argv[2]
print("READY", flush=True)
while not os.path.exists(go):
    time.sleep(0.001)
try:
    with Store(database) as store:
        store.summary()
    print("OK")
except Exception as exc:
    print(f"{exc} / {exc.__cause__!r}")
"""


@pytest.mark.skipif(os.name != "posix", reason="POSIX directory and lock semantics")
def test_concurrent_processes_creating_one_new_database_all_open(tmp_path):
    root = Path(storage_module.__file__).resolve().parents[1]
    environment = {**os.environ, "PYTHONPATH": str(root)}
    outcomes = []
    for index in range(4):
        go = tmp_path / f"go-{index}"
        # A fresh nested location, so the processes race to create the
        # directories, the database file, its schema and its WAL switch.
        database = tmp_path / f"case-{index}" / "x" / "data" / "audit.db"
        openers = [
            subprocess.Popen(
                [sys.executable, "-c", _CONCURRENT_OPENER, str(database), str(go)],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                env=environment,
            )
            for _ in range(4)
        ]
        # Release them together once every process has imported the store.
        for opener in openers:
            assert opener.stdout.readline().strip() == "READY"
        go.touch()
        for opener in openers:
            output, _ = opener.communicate(timeout=60)
            outcomes.append(output.strip())

    assert outcomes == ["OK"] * 16


def _change_during_sidecar_lookup(monkeypatch, sidecar, change):
    """Change the name after a successful lookup, before final validation."""
    if storage_module._lock_preserving_open():
        real_open = os.open

        def open_then_change(target, *args, **kwargs):
            descriptor = real_open(target, *args, **kwargs)
            if target == sidecar.name:
                change()
            return descriptor

        monkeypatch.setattr(os, "open", open_then_change)
    else:
        # macOS checks stat, access, then stat again. Opening the sidecar
        # here could release the process's SQLite locks on close. Keep the
        # real access check and its no-follow and effective-ID behavior.
        check = storage_module._refuse_as_open_would

        def check_then_change(mode, flags, target, accessible):
            check(mode, flags, target, accessible)
            if target == sidecar.name:
                change()

        monkeypatch.setattr(storage_module, "_refuse_as_open_would", check_then_change)


@pytest.mark.skipif(os.name != "posix", reason="POSIX link-count semantics")
@pytest.mark.parametrize("suffix", ["-journal", "-wal", "-shm"])
def test_sidecar_removed_by_its_owner_during_lookup_is_absent(
    tmp_path, monkeypatch, suffix
):
    # Another connection committing, checkpointing or closing removes its
    # sidecar during validation. The old file no longer describes the name.
    path = tmp_path / "audit.db"
    with Store(path) as store:
        store.summary()
    sidecar = path.with_name(path.name + suffix)
    sidecar.write_bytes(b"")
    sidecar.chmod(0o600)
    directory = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        _change_during_sidecar_lookup(monkeypatch, sidecar, sidecar.unlink)
        present = storage_module._validate_sqlite_sidecars(
            path, directory, writable=True, prefix="STORAGE_PATH"
        )
    finally:
        monkeypatch.undo()
        os.close(directory)
    assert not sidecar.exists()
    assert suffix not in present


@pytest.mark.skipif(os.name != "posix", reason="POSIX link-count semantics")
@pytest.mark.parametrize("replacement", ["hard_linked", "private"])
def test_sidecar_replaced_after_its_unlink_is_validated_not_skipped(
    tmp_path, monkeypatch, replacement
):
    path = tmp_path / "audit.db"
    with Store(path) as store:
        store.summary()
    sidecar = path.with_name(path.name + "-journal")
    sidecar.write_bytes(b"")
    sidecar.chmod(0o600)
    # Allocate the replacement while the old inode still exists, including
    # on systems where no descriptor holds the old inode after unlink.
    other = tmp_path / "replacement"
    other.write_bytes(b"")
    other.chmod(0o600)
    lookups = 0

    def replace_once():
        nonlocal lookups
        lookups += 1
        if lookups == 1:
            sidecar.unlink()
            os.link(other, sidecar)
            if replacement == "private":
                other.unlink()

    directory = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        _change_during_sidecar_lookup(monkeypatch, sidecar, replace_once)
        if replacement == "hard_linked":
            with pytest.raises(
                StorageSchemaError, match=r"^STORAGE_PATH:UNSAFE_DATABASE$"
            ):
                storage_module._validate_sqlite_sidecars(
                    path, directory, writable=True, prefix="STORAGE_PATH"
                )
        else:
            present = storage_module._validate_sqlite_sidecars(
                path, directory, writable=True, prefix="STORAGE_PATH"
            )
            assert "-journal" in present
    finally:
        monkeypatch.undo()
        os.close(directory)
    assert lookups == 2


@pytest.mark.skipif(os.name != "posix", reason="POSIX link-count semantics")
def test_sidecar_name_that_never_settles_is_refused(tmp_path, monkeypatch):
    path = tmp_path / "audit.db"
    with Store(path) as store:
        store.summary()
    sidecar = path.with_name(path.name + "-journal")
    sidecar.write_bytes(b"")
    sidecar.chmod(0o600)
    lookups = 0

    def replace_each_time():
        nonlocal lookups
        lookups += 1
        other = tmp_path / "replacement"
        other.write_bytes(b"")
        other.chmod(0o600)
        os.replace(other, sidecar)

    directory = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        _change_during_sidecar_lookup(monkeypatch, sidecar, replace_each_time)
        with pytest.raises(StorageSchemaError, match=r"^STORAGE_PATH:UNSAFE_DATABASE$"):
            storage_module._validate_sqlite_sidecars(
                path, directory, writable=True, prefix="STORAGE_PATH"
            )
    finally:
        monkeypatch.undo()
        os.close(directory)
    assert lookups == storage_module._SIDECAR_LOOKUP_ATTEMPTS


@pytest.mark.skipif(os.name != "posix", reason="POSIX link-count semantics")
def test_sidecar_with_a_second_link_is_still_refused(tmp_path):
    path = tmp_path / "audit.db"
    with Store(path) as store:
        store.summary()
    sidecar = path.with_name(path.name + "-journal")
    sidecar.write_bytes(b"")
    sidecar.chmod(0o600)
    os.link(sidecar, tmp_path / "elsewhere")
    with pytest.raises(StorageSchemaError, match="STORAGE_PATH:UNSAFE_DATABASE"):
        storage_module._validate_sqlite_sidecars(
            path, None, writable=True, prefix="STORAGE_PATH"
        )


def test_new_database_wal_switch_waits_out_a_concurrent_writer(
    tmp_path, monkeypatch
):
    # Switching a new rollback-journal database into WAL fails at once with
    # SQLITE_BUSY, without the busy handler, while another connection holds
    # a write lock (for example another opener's schema transaction).
    path = tmp_path / "audit.db"
    real_initialize = Store._initialize_schema
    holders = []

    def initialize_then_contend(self):
        real_initialize(self)
        holder = sqlite3.connect(path, isolation_level=None, check_same_thread=False)
        holder.execute("BEGIN IMMEDIATE")
        holders.append(holder)
        threading.Timer(0.2, holder.rollback).start()

    monkeypatch.setattr(Store, "_initialize_schema", initialize_then_contend)
    try:
        with Store(path) as store:
            mode = store.connection.execute("PRAGMA journal_mode").fetchone()[0]
            assert mode == "wal"
    finally:
        for holder in holders:
            holder.close()
    assert len(holders) == 1
