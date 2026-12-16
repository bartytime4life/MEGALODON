"""Disposable recovery checks. Never open the operator's catalog."""
import sqlite3
import subprocess
import sys
from contextlib import closing

import pytest

from megalodon import packet_compaction
from tools import preview_rollup as preview

STAMP = "2026-01-01T00:00:00Z"
SOURCE = dict(id="a"*32, compacted_to="b"*32, records=49823, first_at=STAMP, last_at=STAMP)


def seed(db):
    db.executescript("""
        CREATE TABLE events(id INTEGER PRIMARY KEY, observed_at, interface, src_ip, dst_ip, protocol, src_port, dst_port, byte_count);
        CREATE TABLE actions(id);
        CREATE TABLE detections(id, event_id);
        CREATE TABLE detection_actions(detection_id, action_id);
        CREATE TABLE ingestion_run_events(event_id INTEGER PRIMARY KEY,run_id);
        CREATE TABLE ingestion_runs(id INTEGER PRIMARY KEY,source,receipt_version,status,termination_reason,started_at);
        INSERT INTO ingestion_runs VALUES (1,'jsonl',3,'completed','source_exhausted','2026-01-01T00:00:00Z');
    """)
    db.executemany("INSERT INTO events VALUES (?,?,'test','192.0.2.1','192.0.2.2','TCP',25,?,?)",
                   ((i, STAMP, 80 + i % 2, 64 + i % 3) for i in range(1, SOURCE["records"] + 1)))
    db.execute("INSERT INTO ingestion_run_events SELECT id,1 FROM events")
    db.commit()


@pytest.mark.parametrize(("field", "replacement"), [
    ("dst_port", 443), ("protocol", "UDP"), ("bucket_start", "2026-01-01T00:05:00.000000Z"),
    ("first_event_id", True), ("last_event_id", 4096), ("interface", "other"),
])
def test_equal_totals_wrong_conversation(monkeypatch, field, replacement):
    original = packet_compaction._group

    def wrong_field(events, source_id):
        rows = original(events, source_id)
        rows[0][2][field] = replacement
        return rows

    monkeypatch.setattr(packet_compaction, "_group", wrong_field)
    with closing(sqlite3.connect(":memory:")) as db:
        seed(db)
        db.execute("PRAGMA query_only=ON")
        with pytest.raises(ValueError, match="Conversation mismatch"):
            preview.replay(SOURCE, db, 8*1024**2)


def test_disposable_backup_after_interrupted_restore(tmp_path):
    # A separate process exits with a partial, uncommitted fixture restore.
    backup = tmp_path / "backup.db"
    staging = tmp_path / "stage.db"
    with closing(sqlite3.connect(":memory:")) as original, closing(sqlite3.connect(backup)) as copy:
        seed(original)
        original.backup(copy)
        assert copy.execute("PRAGMA integrity_check").fetchone() == ("ok",)
    with closing(sqlite3.connect(staging)) as db:
        db.execute("CREATE TABLE marker(value)")
        db.execute("INSERT INTO marker VALUES (1)")
        db.commit()
    result = subprocess.run([sys.executable, "-IB", "-c", """
import os, sqlite3
db = sqlite3.connect('stage.db')
db.execute('BEGIN IMMEDIATE')
db.execute('DELETE FROM marker')
db.execute('CREATE TABLE partial(data)')
db.execute('INSERT INTO partial VALUES (zeroblob(3145728))')
os._exit(73 if db.in_transaction else 74)
"""], cwd=tmp_path, timeout=20, check=False)
    assert result.returncode == 73
    with closing(sqlite3.connect(staging)) as db, closing(sqlite3.connect(backup.as_uri()+"?mode=ro", uri=True)) as copy:
        assert db.execute("SELECT * FROM marker").fetchall() == [(1,)]
        assert not db.execute("SELECT 1 FROM sqlite_master WHERE name='partial'").fetchall()
        copy.backup(db)
        db.execute("PRAGMA query_only=ON")
        stats = preview.replay(SOURCE, db, staging.stat().st_size)
        assert stats["events"] == 49823
        assert stats["summaries"] == 98
        assert stats["recorded_bytes"] == sum(64+i%3 for i in range(1,49824))
        assert stats["runs"] == 1
