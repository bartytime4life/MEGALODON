"""Preview one protected missing rollup. No apply mode or persisted summary."""
from contextlib import closing, nullcontext
import json
import os
import re
import sqlite3
import sys
import time
from pathlib import Path


def require(condition):
    if not condition:
        raise ValueError("Preview precondition failed")


def select(entries, key):
    require(re.fullmatch("[0-9a-f]{32}", key))
    matches = [e for e in entries if e["id"] == key]
    require(len(matches) == 1)
    source = matches[0]
    target = source["compacted_to"]
    require(re.fullmatch("[0-9a-f]{32}", target) and target != key)
    require(source["state"] == "needs_review" and source["kind"] == "core"
            and source["category"] == "packets" and source.get("legacy") is False
            and source["compaction_state"] == "complete" and source["path"] == key + ".db"
            and type(source["records"]) is int and 0 < source["records"] <= 100000)
    require(not any(e["id"] == target or e.get("source_segment") == key
                    or (e is not source and e.get("compacted_to") == target) for e in entries))
    return source


class Replay:
    """Adapt the installed compactor. Only the ephemeral destination is writable."""
    clock = staticmethod(time.time)

    def __init__(self, source, db, memory, size):
        self.source, self.db, self.memory, self.size = source, db, memory, size
        self.target = dict(id=source["compacted_to"], source_segment=source["id"],
                           category="packet_rollups", state="closed")
        self._catalog = {"entries": [self.target]}
        self._write_metrics = {"commits": 0}

    def _db(self, entry):
        if entry is self.source:
            return nullcontext(self.db)
        return self._writer_db(entry)

    def _writer_db(self, entry):
        require(entry is self.target)
        return nullcontext(self.memory)

    def _size(self, entry):
        if entry is self.source:
            return self.size
        require(entry is self.target)
        return self.memory.execute("PRAGMA page_count").fetchone()[0] * 4096

    def _ensure_space(self, reserve):
        require(0 <= reserve <= 32 * 1024**2)


def verify_conversations(db, memory, source_id, batch_size):
    """Recompute the exact summary fields independently in bounded source batches."""
    from datetime import datetime, timezone

    from megalodon.packet_compaction import BUCKET_SECONDS

    fields = ("interface", "src_ip", "dst_ip", "protocol", "src_port", "dst_port")
    rows = iter(memory.execute("SELECT observed_at,data FROM records "
                               "WHERE source='packet-conversation-summary' ORDER BY id"))
    events = db.execute("SELECT id,observed_at,interface,src_ip,dst_ip,protocol,src_port,dst_port,byte_count "
                        "FROM events ORDER BY id")
    while batch := events.fetchmany(batch_size):
        expected = {}
        for event in batch:
            stamp = event["observed_at"]
            instant = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
            require(instant.utcoffset() is not None)
            seconds = int(instant.timestamp() // BUCKET_SECONDS) * BUCKET_SECONDS
            bucket = datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000000Z")
            key = (bucket, *(event[name] for name in fields))
            if key not in expected:
                expected[key] = dict(kind="conversation_v1", source_segment=source_id, bucket_start=bucket,
                                     first_at=stamp, last_at=stamp, first_event_id=event["id"],
                                     packet_count=0, byte_count=0, **{name: event[name] for name in fields})
            group = expected[key]
            group["first_at"] = min(group["first_at"], stamp)
            group["last_at"] = max(group["last_at"], stamp)
            group["last_event_id"] = event["id"]
            group["packet_count"] += 1
            group["byte_count"] += event["byte_count"]
        for group in expected.values():
            row = next(rows, None)
            if (row is None or row[0] != group["first_at"]
                    or json.dumps(json.loads(row[1]), sort_keys=True) != json.dumps(group, sort_keys=True)):
                raise ValueError("Conversation mismatch")
    if next(rows, None) is not None:
        raise ValueError("Conversation mismatch")


def replay(source, db, size):
    from megalodon import packet_compaction as pc, evidence_storage as evidence

    deadline = time.monotonic() + 30
    db.set_progress_handler(lambda: int(time.monotonic() > deadline), 1000)
    require(db.execute("PRAGMA integrity_check(1)").fetchone()[0] == "ok")
    require(db.execute("PRAGMA foreign_key_check").fetchone() is None)
    count, total, first, last = db.execute(
        "SELECT count(*),sum(byte_count),min(observed_at),max(observed_at) FROM events").fetchone()
    require(count == source["records"] and evidence.epoch(first) == evidence.epoch(source["first_at"])
            and evidence.epoch(last) == evidence.epoch(source["last_at"]))
    db.row_factory = sqlite3.Row
    with closing(sqlite3.connect(":memory:")) as memory:
        memory.executescript("""
            PRAGMA page_size=4096;
            PRAGMA max_page_count=8192;
            PRAGMA temp_store=MEMORY;
            CREATE TABLE records(id INTEGER PRIMARY KEY, observed_at TEXT NOT NULL,
                recorded_at TEXT NOT NULL, source TEXT NOT NULL, data TEXT NOT NULL);
            CREATE INDEX records_time ON records(observed_at);
            CREATE TABLE checkpoints(key TEXT PRIMARY KEY, value TEXT NOT NULL);
        """)
        lab = Replay(source, db, memory, size)
        step = 0
        for _ in range(256):
            step += 1
            require(time.monotonic() < deadline)
            result = pc.step(lab, source, lab.target)
            if result is True:
                break
            require(result is False)
        else:
            raise ValueError("Step limit")
        evidence.EvidenceStorage._check_compact_source(lab, source)
        verify_conversations(db, memory, source["id"], pc.EVENT_BATCH)
        progress = pc._read_checkpoint(lab, lab.target)
        require(progress["processed_bytes"] == total and progress["processed_count"] == count)
        groups = memory.execute("SELECT count(*) FROM records WHERE source='packet-conversation-summary'").fetchone()[0]
        return dict(events=count, recorded_bytes=total, summaries=groups, steps=step,
                    findings=progress["finding_count"], actions=progress["action_count"],
                    runs=progress["run_count"])


def retention_preview(source, policy, now):
    """Project only the installed age rule. Never instantiate a live evidence manager."""
    from types import SimpleNamespace

    from megalodon import evidence_storage as evidence

    require(type(policy) is dict)
    validated = evidence.policy_value({k: policy[k] for k in ("profile", "retention_days", "cap_bytes")})
    require(validated == policy)
    require(source["state"] == "needs_review" and source["first_at"])
    expired = evidence.EvidenceStorage._expired(SimpleNamespace(clock=lambda: now), source, validated)
    return dict(retention_days=validated["retention_days"], checked_utc=evidence.utc(now),
                expires_by_age_utc=evidence.utc(evidence.epoch(source["first_at"]) +
                                               validated["retention_days"] * 86400),
                age_eligible_if_closed=expired, capacity_evaluated=False, restore_authorized=False,
                warning=("Closing this protected source would make it eligible for immediate age cleanup. "
                         "Keep it protected." if expired else
                         "Below the age threshold. Capacity cleanup can still apply. Keep it protected."))


def preview(tester, key):
    from megalodon import storage, managed_detections as managed, local_install
    root = managed.folder()
    default = local_install.install_paths().data / "megalodon.db"

    def lookup():
        entries, policy = tester._catalog_snapshot(root, default)
        return select(entries, key), policy

    source, policy = lookup()
    path = root / source["path"]
    with tester._private_file(path) as (directory, fd):
        before = managed._identity(fd)
        require(before[:2] == (source["dev"], source["ino"]) and os.fstat(fd).st_size <= 64 * 1024**2)

        def stable():
            require(storage._path_matches_descriptor(path, fd) and before == managed._identity(fd))
            sidecars = storage._validate_sqlite_sidecars(path, directory, writable=False, prefix="EVIDENCE")
            require("-journal" not in sidecars)
            if "-wal" in sidecars:
                require(os.stat(path.name + "-wal", dir_fd=directory, follow_symlinks=False).st_size == 0)
            for suffix in ("", "-wal", "-shm", "-journal"):
                try:
                    os.stat(source["compacted_to"] + ".db" + suffix, dir_fd=directory, follow_symlinks=False)
                except FileNotFoundError:
                    continue
                raise ValueError("Existing destination")

        stable()
        anchor = storage._anchored_database_path(fd, path, "EVIDENCE")
        uri = anchor.as_uri() + "?mode=ro&immutable=1&cache=private"
        with closing(sqlite3.connect(uri, uri=True, timeout=0)) as db:
            storage._validate_connection_path(db, path, "EVIDENCE", anchor=anchor)
            db.executescript("PRAGMA trusted_schema=OFF; PRAGMA temp_store=MEMORY;")
            storage.DashboardStore._enable_query_only(db)
            storage.DashboardStore._validate_current_schema(db)
            metrics = replay(source, db, os.fstat(fd).st_size)
        require(lookup() == (source, policy))
        stable()
        return metrics, retention_preview(source, policy, time.time())


def main():
    receipt = dict(schema="rollup-preview-v1", result="BLOCKED", applied=False, acceptance="HOLD",
                   utc=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
    try:
        receipt["stage"] = "Use installed Linux Python -IB and one 32-digit lowercase hexadecimal segment ID"
        require(sys.platform == "linux" and os.geteuid() != 0 and sys.flags.isolated
                and sys.dont_write_bytecode and len(sys.argv) == 2 and re.fullmatch("[0-9a-f]{32}", sys.argv[1]))
        receipt["stage"] = "Installed wheel and managed desktop identity"
        import importlib.util
        spec = importlib.util.spec_from_file_location("rollup_tester", Path(__file__).with_name("megalodon_tester.py"))
        tester = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = tester
        spec.loader.exec_module(tester)
        version, digest = tester.installed_package()
        tester.desktop_identity(digest, version)
        receipt.update(package_sha256=digest, source_id=sys.argv[1], stage="Protected source and in-memory verification")
        metrics, retention = preview(tester, sys.argv[1])
        tester.desktop_identity(digest, version)
        receipt.update(result="PREVIEW_ONLY", retention=retention, conversations_verified=True, stage="Memory copy discarded", metrics=metrics)
    except Exception as exc:
        receipt["error"] = type(exc).__name__
    print(json.dumps(receipt, indent=2))
    return int(receipt["result"] != "PREVIEW_ONLY")


if __name__ == "__main__":
    raise SystemExit(main())
