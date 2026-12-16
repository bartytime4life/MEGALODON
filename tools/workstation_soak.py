"""Bounded synthetic Store cycles. Caller verifies the installed build first."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

STAMP = datetime(2026, 1, 1, tzinfo=timezone.utc)
ROWS = 100
RESERVE = 256 * 1024**2

# Only the child exits abruptly. Never pass a production path to this code.
_INTERRUPTION = """
import os, sqlite3
os.umask(0o077)
db = sqlite3.connect("file:fixture.db?mode=rw", uri=True)
db.execute("BEGIN IMMEDIATE")
changed = db.execute("DELETE FROM events").rowcount
os._exit(73 if changed == 100 and db.in_transaction else 74)
"""


def _require(ok, problem):
    if not ok:
        raise ValueError(problem)


def _interrupt(folder):
    result = subprocess.run(
        [sys.executable, "-IB", "-c", _INTERRUPTION], cwd=folder,
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        timeout=15, check=False,
    )
    _require(result.returncode == 73, "Uncommitted child exit unconfirmed")


def _cycle(path, cycle):
    from megalodon.models import PacketEvent
    from megalodon.storage import DashboardStore, Store

    stamp = STAMP + timedelta(seconds=cycle)
    batch = [(PacketEvent(stamp, "192.0.2.1", "198.51.100.2", "TCP", byte_count=n), [], [])
             for n in range(ROWS)]
    with Store(path, create=cycle == 0, max_database_bytes=32 * 1024**2) as db:
        db.record_event_bundles(batch)
        if cycle:
            preview = db.preview_purge(stamp, batch_limit=ROWS)
            _require(preview["candidate_total"] == ROWS, "Unexpected retention candidates")
            result = db.purge_before(stamp, batch_limit=ROWS, preview_token=preview["preview_token"])
            _require(result["deleted"]["events"] == ROWS, "Retention count mismatch")
    # First and every 120 cycles, interrupt of an isolated SQLite writer.
    interrupted = cycle % 120 == 0
    if interrupted:
        _interrupt(path.parent)
    with Store(path, create=False) as db:
        rows = db.connection.execute("SELECT observed_at, byte_count FROM events ORDER BY id").fetchall()
        _require([tuple(row) for row in rows] == [(stamp.isoformat(), n) for n in range(ROWS)],
                 "Recovered records differ")
        _require(db.connection.execute("PRAGMA quick_check").fetchone()[0] == "ok",
                 "SQLite quick_check failed")
    with DashboardStore(path) as reader:
        _require(reader.summary()["events"] == ROWS, "Dashboard count mismatch")
    return interrupted


def _sample():
    values = {}
    if sys.platform == "linux":
        try:
            stat = Path("/proc/self/statm").read_text().split()
            values["rss_bytes"] = int(stat[1]) * os.sysconf("SC_PAGE_SIZE")
            values["threads"] = len(os.listdir("/proc/self/task"))
            values["fds"] = len(os.listdir("/proc/self/fd"))
        except (OSError, IndexError, ValueError):
            pass
    return values


def run(directory: Path, seconds: int):
    """Measure this runner, excluding child CPU. Keep evidence after cancellation."""
    if type(seconds) is not int or not 1 <= seconds <= 604800:
        raise ValueError("Duration outside 1–604800 seconds")
    started = time.monotonic()
    cpu = time.process_time()
    cycles = interruptions = peak = 0
    metrics = {}

    def receipt(state, detail):
        return [dict(check="Synthetic database endurance", state=state,
                     detail=detail, metrics=metrics)]

    try:
        with (directory / "soak.jsonl").open("x", encoding="utf8") as log, \
                tempfile.TemporaryDirectory(dir=directory) as folder:
            path = Path(folder) / "fixture.db"
            while True:
                if shutil.disk_usage(directory).free < RESERVE:
                    return receipt("BLOCKED", "Less than 256 MiB free on test volume.")
                tick = time.monotonic()
                interruptions += int(_cycle(path, cycles))
                cycles += 1
                elapsed = time.monotonic() - started
                sample = _sample()
                peak = max(peak, sample.get("rss_bytes", 0))
                if peak:
                    sample["sampled_peak_rss_bytes"] = peak
                metrics = dict(
                    cycles=cycles, rows_written=cycles * ROWS, rows_retained=ROWS,
                    rows_purged=(cycles - 1) * ROWS, recovered_transactions=interruptions,
                    elapsed_s=round(elapsed, 3), target_s=seconds,
                    runner_cpu_s=round(time.process_time() - cpu, 4),
                    db_bytes=path.stat().st_size, cycle_ms=round((time.monotonic() - tick) * 1000, 3),
                    **sample,
                )
                print(json.dumps(metrics, allow_nan=False), file=log, flush=True)
                print(f"Database • {elapsed:.1f}/{seconds}s • {cycles} cycles", file=sys.stderr, flush=True)
                if elapsed >= seconds and cycles >= 2:
                    break
                time.sleep(max(0, min(30, seconds - elapsed)))
    except (OSError, ImportError) as exc:
        return receipt("BLOCKED", f"Check test volume and package availability ({type(exc).__name__}).")
    except Exception as exc:
        if str(exc) == "STORAGE_PATH:UNSAFE_ANCESTOR":
            return receipt("BLOCKED", "Store rejected test volume ancestry. Use a trusted private output path.")
        return receipt("FAIL", f"Cycle {cycles + 1} incomplete ({type(exc).__name__}). Review soak.jsonl.")
    return receipt("PASS", "Store retention, interrupted SQLite rollback, record order and dashboard "
                   "counts verified. Metrics cover the test runner, not the desktop service.")


def sqlite_control(directory, large=False):
    """Independent SQLite workload. No MEGALODON schema or service claims."""
    from contextlib import closing
    import sqlite3

    results = []
    with tempfile.TemporaryDirectory(dir=directory) as folder:
        path = Path(folder) / "fixture.db"
        for count in (100, 1000, 10000, 100000, 1000000) if large else (100,):
            label = f"SQLite control • {count:,} rows"
            if shutil.disk_usage(directory).free < 2 * RESERVE:
                results.append(dict(check=label, state="BLOCKED", detail="Reserve 512 MiB on the output volume."))
                break
            with closing(sqlite3.connect(path)) as db:
                _require(db.execute("PRAGMA journal_mode=WAL").fetchone()[0] == "wal", "WAL unavailable")
                db.execute("CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, label TEXT)")
                old = db.execute("SELECT count(*) FROM events").fetchone()[0]
                start = time.monotonic()
                db.executemany("INSERT INTO events VALUES (?,?)", ((i, f"sample Δ {i}") for i in range(old, count)))
                db.commit()
                write_ms = round((time.monotonic() - start) * 1000, 2)
                wal = Path(str(path) + "-wal").stat().st_size
                if count == 100:
                    _interrupt(folder)
                start = time.monotonic()
                with closing(sqlite3.connect(path)) as reader:
                    page = reader.execute("SELECT * FROM events ORDER BY id DESC LIMIT 25").fetchall()
                    query_ms = round((time.monotonic() - start) * 1000, 3)
                    valid = (page == [(i, f"sample Δ {i}") for i in range(count - 1, count - 26, -1)]
                             and reader.execute("SELECT count(*), sum(id) FROM events").fetchone()
                             == (count, count * (count - 1) // 2)
                             and reader.execute("PRAGMA quick_check").fetchone() == ("ok",))
                valid = valid and db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()[0] == 0
                results.append(dict(check=label, state="PASS" if valid else "FAIL",
                                    detail=("Uncommitted child exit. " if count == 100 else "") +
                                    "Independent SQLite count, sum, Unicode page, integrity and checkpoint.",
                                    metrics=dict(inserted=count-old, insert_ms=write_ms, read_open_page_ms=query_ms,
                                                 wal_bytes_before_checkpoint=wal, database_bytes=path.stat().st_size)))
                if not valid:
                    break
    return results
