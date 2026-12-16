"""Synthetic fixtures only. No managed desktop or owner files."""
from contextlib import closing
import os
import sqlite3
import sys

import pytest

from tools import archive_rehearsal as lab, preview_rollup


@pytest.mark.skipif(sys.platform != "linux" or getattr(os, "geteuid", lambda: 0)() == 0,
                    reason="Native unprivileged Linux engine")
def test_restore_after_real_copy_interruption(tmp_path):
    from megalodon import sqlite_recovery
    result = lab.rehearse(tmp_path, preview_rollup, sqlite_recovery)
    assert result["metrics"]["events"] == lab.ROWS
    assert result["metrics"]["summaries"] == 98
    assert all(result[k] for k in ("wrong_digest_refused", "collision_refused",
                                   "interrupted_copy", "originals_unchanged", "restored_rows_verified"))


def test_occupied_lab_is_unchanged(tmp_path):
    file = tmp_path / "partial.db"
    file.write_bytes(b"previous attempt")
    with pytest.raises(lab.RehearsalError, match="empty lab"):
        lab.rehearse(tmp_path, None, None)
    assert list(tmp_path.iterdir()) == [file]
    assert file.read_bytes() == b"previous attempt"


@pytest.mark.parametrize(("sql", "stage"), [
    ("UPDATE events SET dst_port=443 WHERE id=2", "row comparison"),
    ("UPDATE ingestion_runs SET processed_count=1", "run receipt"),
    ("DELETE FROM ingestion_run_events WHERE event_id=9", "run links"),
])
def test_structurally_valid_but_wrong_restore(tmp_path, sql, stage):
    fixture = tmp_path / "fixture.db"
    lab.seed(fixture)
    with closing(sqlite3.connect(fixture)) as db:
        db.execute(sql)
        db.commit()
        assert db.execute("PRAGMA integrity_check").fetchone() == ("ok",)
    with pytest.raises(lab.RehearsalError, match=stage):
        lab.verify_restored(fixture, preview_rollup)
