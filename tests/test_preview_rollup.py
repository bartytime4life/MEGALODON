import sqlite3
from contextlib import closing

import pytest

from tools import preview_rollup as preview

KEY = "a" * 32
TIME = "2026-01-01T00:00:00Z"
ENTRY = dict(id=KEY, path=KEY + ".db", kind="core", category="packets", state="needs_review",
             legacy=False, compaction_state="complete", compacted_to="b" * 32, records=1,
             first_at=TIME, last_at=TIME)


@pytest.mark.parametrize("change", [dict(state="open"), dict(legacy=True), dict(records=0),
                                     dict(path="../bad"), dict(compacted_to=KEY), dict(compaction_state="building")])
def test_reject_change(change):
    with pytest.raises(ValueError):
        preview.select([{**ENTRY, **change}], KEY)


def test_conflicts():
    assert preview.select([ENTRY], KEY) == ENTRY
    for extra in [ENTRY, dict(id="b"*32), dict(id="c"*32, source_segment=KEY),
                  dict(id="d"*32, compacted_to="b"*32)]:
        with pytest.raises(ValueError):
            preview.select([ENTRY, extra], KEY)


def test_replay(monkeypatch):
    with closing(sqlite3.connect(":memory:")) as db:
        db.executescript("""
            CREATE TABLE events(id, observed_at, interface, src_ip, dst_ip, protocol, src_port, dst_port, byte_count);
            INSERT INTO events VALUES (1,'2026-01-01T00:00:00Z','test','192.0.2.1','192.0.2.2','TCP',25,80,73);
            CREATE TABLE actions(id);
            CREATE TABLE detections(id, event_id);
            CREATE TABLE detection_actions(detection_id, action_id);
            CREATE TABLE ingestion_run_events(event_id,run_id);
            INSERT INTO ingestion_run_events VALUES (1,1);
            CREATE TABLE ingestion_runs(id,source,receipt_version,status,termination_reason,started_at);
            INSERT INTO ingestion_runs VALUES (1,'jsonl',3,'completed','source_exhausted','2026-01-01T00:00:00Z');
            PRAGMA query_only=ON;
        """)
        changes = db.total_changes
        result = preview.replay(ENTRY, db, 1024**2)
        assert result["events"] == result["runs"] == result["summaries"] == 1
        assert result["recorded_bytes"] == 73
        assert changes == db.total_changes
        with pytest.raises(ValueError):
            preview.replay(dict(ENTRY, records=2), db, 1024**2)
        with pytest.raises(ValueError):
            preview.replay(ENTRY, db, 1)
        from megalodon import packet_compaction
        original = packet_compaction._group

        def wrong_total(events, source_id):
            rows = original(events, source_id)
            rows[0][2]["byte_count"] += 1
            return rows

        monkeypatch.setattr(packet_compaction, "_group", wrong_total)
        with pytest.raises(ValueError, match="totals changed"):
            preview.replay(ENTRY, db, 1024**2)
