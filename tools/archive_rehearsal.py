"""Linux synthetic archive rehearsal. No input paths, real catalog or production writes."""
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile

STAMP = "2026-01-01T00:00:00Z"
ROWS = 49823
SOURCE = dict(id="a"*32, compacted_to="b"*32, records=ROWS, first_at=STAMP, last_at=STAMP)
RESERVE = 256 * 1024**2


class RehearsalError(ValueError):
    """Only fixed stage labels may enter the receipt."""


def require(ok, stage):
    if not ok:
        raise RehearsalError(stage)


def seed(path):
    from megalodon import storage

    require(storage.SCHEMA_VERSION == 3, "schema")
    path.touch(mode=0o600, exist_ok=False)
    with closing(sqlite3.connect(path)) as db:
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA temp_store=MEMORY")
        for sql in (*storage.SCHEMA_V1_STATEMENTS, *storage.SCHEMA_V3_STATEMENTS):
            db.execute(sql)
        db.execute("PRAGMA user_version=3")
        db.execute("""INSERT INTO ingestion_runs
            (id,started_at,finished_at,source,status,processed_count,detection_count,termination_reason)
            VALUES (1,?,?,'jsonl','completed',?,0,'source_exhausted')""", (STAMP, STAMP, ROWS))
        db.executemany("""INSERT INTO events
            (id,observed_at,src_ip,dst_ip,protocol,src_port,dst_port,tcp_flags,byte_count,interface,metadata_json)
            VALUES (?,?,'192.0.2.1','192.0.2.2','TCP',1025,?,'',?,'test','{}')""",
            ((i, STAMP, 80 + i % 2, 64 + i % 3) for i in range(1, ROWS+1)))
        db.execute("INSERT INTO ingestion_run_events SELECT 1,id FROM events")
        db.commit()


def fingerprint(path):
    with path.open("rb") as stream:
        return "sha256:" + hashlib.file_digest(stream, "sha256").hexdigest()


# Simulate a lost worker after SQLite has started copying pages. Only the
# disposable child exits abruptly. Neither path comes from the command line.
INTERRUPT = """
import os, sqlite3
os.umask(0o077)
def progress(status, remaining, total):
    if status == sqlite3.SQLITE_OK and 0 < remaining < total:
        os._exit(73)
src = sqlite3.connect("file:archive.db?mode=ro&immutable=1", uri=True)
dst = sqlite3.connect("partial.db")
src.backup(dst, pages=16, progress=progress)
"""


def verify_restored(path, preview):
    from megalodon import storage

    with closing(sqlite3.connect(path.as_uri()+"?mode=ro&immutable=1", uri=True)) as db:
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA temp_store=MEMORY")
        storage.DashboardStore._enable_query_only(db)
        storage.DashboardStore._validate_current_schema(db)
        # A consistent rollup of altered source rows is still an incorrect restore.
        for index, row in enumerate(db.execute("SELECT * FROM events ORDER BY id"), 1):
            require(row == (index, STAMP, "192.0.2.1", "192.0.2.2", "TCP", 1025, 80+index%2,
                            "", None, 64+index%3, "test", "{}"), "row comparison")
        require(db.execute("SELECT COUNT(*) FROM ingestion_run_events WHERE run_id=1").fetchone() == (ROWS,),
                "run links")
        require(db.execute("SELECT * FROM ingestion_runs").fetchall() == [
            (1, STAMP, STAMP, "jsonl", "completed", ROWS, 0, 0, 3, None, "source_exhausted")], "run receipt")
        metrics = preview.replay(SOURCE, db, path.stat().st_size)
        require(metrics["events"] == ROWS and metrics["runs"] == 1 and metrics["summaries"] == 98
                and metrics["recorded_bytes"] == sum(64+i%3 for i in range(1, ROWS+1))
                and metrics["findings"] == metrics["actions"] == 0, "replay")
        return metrics


def rehearse(root, preview, recovery):
    require(not root.is_symlink() and root.is_dir() and not any(root.iterdir()), "empty lab")
    source = root / "source.db"
    archive = root / "archive.db"
    partial = root / "partial.db"
    restored = root / "restored.db"
    seed(source)
    before = fingerprint(source)
    backup = recovery.backup_database(operation_id="lab-backup", source_path=source, destination_path=archive)
    require(backup["status"] == "completed", "backup")
    digest = backup["artifact_sha256"]
    require(fingerprint(archive) == digest, "archive identity")

    def restore(destination, expected):
        return recovery.restore_backup(operation_id="lab-restore", artifact_path=archive,
                                       expected_artifact_sha256=expected, destination_path=destination)

    bad = restore(restored, "sha256:" + "0"*64)
    require(bad["status"] == "failed" and bad["reason"] == "ARTIFACT_CORRUPT"
            and not restored.exists(), "digest refusal")
    proc = subprocess.run([sys.executable, "-IB", "-c", INTERRUPT], cwd=root, timeout=30,
                          stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    require(proc.returncode == 73 and partial.is_file(), "interrupted copy")
    partial_digest = fingerprint(partial)
    collision = restore(partial, digest)
    require(collision["status"] == "failed" and collision["reason"] == "DESTINATION_EXISTS"
            and fingerprint(partial) == partial_digest, "collision refusal")
    require(restore(restored, digest)["status"] == "completed", "fresh restore")
    metrics = verify_restored(restored, preview)
    require(before == fingerprint(source) and digest == fingerprint(archive), "unchanged originals")
    return dict(metrics=metrics, interrupted_copy=True, wrong_digest_refused=True,
                collision_refused=True, originals_unchanged=True, restored_rows_verified=True)


def main():
    report = dict(schema="archive-rehearsal-v1", result="BLOCKED", synthetic=True, applied=False,
                  acceptance="HOLD")
    try:
        report["stage"] = "Linux installed Python -IB, no arguments"
        require(sys.platform == "linux" and sys.flags.isolated and sys.dont_write_bytecode
                and os.geteuid() != 0 and len(sys.argv) == 1, "launcher")
        os.umask(0o077)
        report["stage"] = "installed wheel"
        import importlib.util

        def sibling(name):
            spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + ".py"))
            module = importlib.util.module_from_spec(spec)
            sys.modules[name] = module
            spec.loader.exec_module(module)
            return module

        version, digest = sibling("megalodon_tester").installed_package()
        report.update(version=version, package_sha256=digest)
        from megalodon import sqlite_recovery
        report["stage"] = "shared memory capacity"
        require(shutil.disk_usage("/dev/shm").free >= RESERVE, "capacity")
        report["stage"] = "synthetic backup, interruption and restore"
        with tempfile.TemporaryDirectory(prefix="MEGALODON-archive-", dir="/dev/shm") as folder:
            outcome = rehearse(Path(folder), sibling("preview_rollup"), sqlite_recovery)
        report.update(outcome, result="PASS", stage="disposable files removed")
    except Exception as exc:
        report["error"] = type(exc).__name__
        if isinstance(exc, RehearsalError):
            report["stage"] = str(exc)
    print(json.dumps(report, indent=2))
    return int(report["result"] != "PASS")


if __name__ == "__main__":
    raise SystemExit(main())
