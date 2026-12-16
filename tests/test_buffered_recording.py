from datetime import datetime, timezone, timedelta
from unittest.mock import patch
import sqlite3
import subprocess
import sys

import pytest

from megalodon.buffered_recording import BufferedRecording
from megalodon.config import Settings, DetectionSettings
from megalodon.models import PacketEvent
from megalodon.storage import Store, IngestionRunError


def event(n=0, **values):
    return PacketEvent(datetime.now(timezone.utc)+timedelta(microseconds=n),
                       '10.0.0.2', '1.1.1.1', values.pop('protocol','TCP'), **values)


@pytest.fixture
def recorder(tmp_path):
    settings=Settings(db_path=tmp_path/'recording.db',detection=DetectionSettings(dns_query_length=10))
    with Store(settings.db_path) as store:
        run=store.start_ingestion_run('jsonl')
        clock=[0.0]
        recorder=BufferedRecording(settings,store,run_id=run,monotonic=lambda:clock[0])
        recorder.clock=clock
        yield recorder


def test_batch_is_invisible_until_two_second_durable_commit(recorder):
    recorder.process(event())
    assert recorder.store.summary()['events']==0
    assert recorder.snapshot()['pending_records']==1
    assert recorder.service.detector.source_high_watermarks=={}
    recorder.clock[0]=1.99;recorder.flush_due()
    assert recorder.store.summary()['events']==0
    recorder.clock[0]=2;recorder.flush_due()
    assert recorder.store.summary()['events']==1
    assert recorder.snapshot()['saved_records']==1
    assert recorder.service.detector.source_high_watermarks
    assert recorder.store.connection.execute('PRAGMA synchronous').fetchone()[0]==2


def test_finding_flushes_prior_traffic_and_linked_receipts_immediately(recorder):
    recorder.process(event())
    results=recorder.process(event(protocol='DNS',dns_query_length=12,dst_port=53))
    assert results
    assert recorder.store.summary()['events']==2
    assert recorder.store.summary()['detections']==1
    assert recorder.store.summary()['actions']==1
    assert recorder.snapshot()['pending_records']==0
    assert recorder.store.connection.execute('PRAGMA foreign_key_check').fetchall()==[]


def test_256_events_are_one_commit(recorder):
    with patch.object(recorder.store,'_connection_commit',wraps=recorder.store._connection_commit) as commit:
        for n in range(256):recorder.process(event(n))
        assert commit.call_count==1
    assert recorder.store.summary()['events']==256


def test_failed_write_preserves_committed_detector_and_no_partial_rows(recorder):
    recorder.process(event())
    original=recorder.store._insert_event
    count=[0]
    def fail_second(values):
        count[0]+=1
        if count[0]==2:raise OSError('disk failed')
        return original(values)
    recorder.process(event())
    with patch.object(recorder.store,'_insert_event',side_effect=fail_second):
        with pytest.raises(OSError):recorder.flush()
    assert recorder.service.detector.source_high_watermarks=={}
    assert recorder.store.summary()['events']==0
    assert recorder.snapshot()['write_failures']==1
    assert recorder.snapshot()['unconfirmed_records']==2


def test_invalid_batch_is_atomic(recorder):
    with pytest.raises(IngestionRunError):
        recorder.store.record_event_bundles([(event(),[],[]),(event(),['invalid'],[])],run_id=recorder.run_id)
    assert recorder.store.summary()['events']==0


def test_size_flush_and_explicit_shutdown_flush(recorder):
    recorder.MAX_BYTES=500
    for n in range(8):recorder.process(event(n))
    assert recorder.commits>0
    recorder.flush()
    assert recorder.store.summary()['events']==8
    assert recorder.snapshot()['pending_bytes']==0


def test_failed_commit_rolls_back_evidence_and_detector(recorder):
    recorder.process(event())
    with patch.object(recorder.store,'_connection_commit',side_effect=sqlite3.OperationalError('database or disk is full')):
        with pytest.raises(IngestionRunError,match='RECONCILIATION_REQUIRED'):recorder.flush()
    assert recorder.store.summary()['events']==0
    assert recorder.service.detector.source_high_watermarks=={}
    assert recorder.snapshot()['unconfirmed_records']==1


def test_sudden_exit_keeps_committed_batch_and_loses_only_pending(tmp_path):
    path=tmp_path/'abrupt.db'
    program='''
import os,sys
from datetime import datetime,timezone
from pathlib import Path
from megalodon.config import Settings
from megalodon.storage import Store
from megalodon.buffered_recording import BufferedRecording
from megalodon.models import PacketEvent
settings=Settings(db_path=Path(sys.argv[1]))
store=Store(settings.db_path)
recorder=BufferedRecording(settings,store,run_id=store.start_ingestion_run('jsonl'))
event=PacketEvent(datetime.now(timezone.utc),'10.0.0.2','1.1.1.1','UDP')
recorder.process(event);recorder.process(event);recorder.flush()
recorder.process(event)
os._exit(0)
'''
    subprocess.run([sys.executable,'-c',program,str(path)],check=True,timeout=10)
    with sqlite3.connect(path) as connection:
        assert connection.execute('PRAGMA quick_check').fetchone()[0]=='ok'
        assert connection.execute('SELECT COUNT(*) FROM events').fetchone()[0]==2
        assert connection.execute('PRAGMA foreign_key_check').fetchall()==[]


@pytest.mark.parametrize("phase,exit_code,committed", [
    ("mid_batch", 41, 2),
    ("before_commit", 42, 2),
    ("after_commit", 43, 5),
])
def test_abrupt_batch_exit_preserves_exact_ledger_and_requires_reconciliation(
    tmp_path, phase, exit_code, committed
):
    """Exit a disposable writer without unwinding its transaction or closing SQLite."""
    path = tmp_path / "interrupted.db"
    program = """
import os
from pathlib import Path
import sys
from datetime import datetime, timezone, timedelta
from megalodon.models import ActionRecord, DetectionResult, PacketEvent
from megalodon.storage import Store

store = Store(Path(sys.argv[1]))
phase = sys.argv[2]
stamp = datetime(2026, 1, 1, tzinfo=timezone.utc)
run = store.start_ingestion_run("sample", started_at=stamp)

def bundle(n):
    when = stamp + timedelta(seconds=n)
    event = PacketEvent(when, "192.0.2.1", "198.51.100.2", "TCP", byte_count=n)
    label = f"synthetic {n}"
    finding = DetectionResult(when, "TEST", "HIGH", event.src_ip, event.dst_ip, label)
    action = ActionRecord(when, "alert", event.src_ip, "not_attempted", label)
    return event, [finding], [action]

store.record_event_bundles([bundle(1), bundle(2)], run_id=run)
insert = store._insert_event
commit = store._connection_commit

def interrupted_insert(values):
    event_id = insert(values)
    if phase == "mid_batch" and event_id == 4:
        assert store.connection.in_transaction
        os._exit(41)
    return event_id

def interrupted_commit():
    assert store.connection.in_transaction
    if phase == "before_commit":
        os._exit(42)
    commit()
    assert not store.connection.in_transaction
    if phase == "after_commit":
        os._exit(43)

store._insert_event = interrupted_insert
store._connection_commit = interrupted_commit
store.record_event_bundles([bundle(3), bundle(4), bundle(5)], run_id=run)
"""
    child = subprocess.run(
        [sys.executable, "-B", "-c", program, str(path), phase], timeout=15, check=False
    )
    assert child.returncode == exit_code
    with Store(path, create=False) as store:
        db = store.connection
        assert db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert not db.execute("PRAGMA foreign_key_check").fetchall()
        pending, = store.pending_ingestion_reconciliation()
        assert pending["status"] == "running"
        assert pending["processed"] == pending["detections"] == pending["actions"] == committed
        assert store.summary() == dict(events=committed, detections=committed,
                                       actions=committed, high_or_critical=committed)
        rows = db.execute(
            "SELECT e.byte_count, d.message, a.reason, a.status "
            "FROM ingestion_run_events r JOIN events e ON e.id=r.event_id "
            "JOIN detections d ON d.event_id=e.id "
            "JOIN detection_actions da ON da.detection_id=d.id "
            "JOIN actions a ON a.id=da.action_id WHERE r.run_id=? ORDER BY e.id",
            (pending["run_id"],),
        )
        assert [tuple(row) for row in rows] == [
            (n, f"synthetic {n}", f"synthetic {n}", "not_attempted")
            for n in range(1, committed + 1)
        ]
        with pytest.raises(IngestionRunError, match="RECONCILIATION_REQUIRED"):
            store.start_ingestion_run("sample")
        receipt = store.mark_ingestion_run_reconciliation_required(
            pending["run_id"], expected_started_at=datetime.fromisoformat(pending["started_at"])
        )
        assert receipt["status"] == "reconciliation_required"
        assert receipt["processed"] == receipt["detections"] == receipt["actions"] == committed

    # A new run can proceed without replaying the uncertain batch or clearing its receipt.
    with Store(path, create=False) as reopened:
        new_run = reopened.start_ingestion_run("sample")
        reopened.record_event_bundles([(event(), [], [])], run_id=new_run)
        assert reopened.finish_ingestion_run(new_run, "source_exhausted")["processed"] == 1
        assert reopened.summary()["events"] == committed + 1
        unresolved, = reopened.pending_ingestion_reconciliation()
        assert unresolved["run_id"] == pending["run_id"]
        assert unresolved["status"] == "reconciliation_required"
