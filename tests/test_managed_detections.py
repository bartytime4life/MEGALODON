"""Network detections read from the installed HUD's managed evidence: `audit_db = "managed"`.

The HUD keeps no single database. It records into segments, about one an hour, and the response engine, another
process, reads the ones the HUD has sealed: as immutable files, taking no lock and making no file. It does not read
the segment being written, so a detection arrives when its segment is sealed.

Most segments here are made by hand: SQLite files with a `detections` table and a catalog naming them, in the test's
own folder. The last tests use the HUD's own storage class, to show a real sealed segment is read and the store is
left as it was.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import sqlite3

import pytest

from megalodon import managed_detections as managed
from megalodon import response_engine as re_
from test_web_scan import only_web

NOW = datetime(2026, 11, 30, 12, 0, tzinfo=timezone.utc)
ATTACKER = "203.0.113.120"
HOST = "192.0.2.10"
TABLE = ("CREATE TABLE detections (id INTEGER PRIMARY KEY AUTOINCREMENT, detected_at TEXT NOT NULL, "
         "rule_id TEXT NOT NULL, severity TEXT NOT NULL, src_ip TEXT NOT NULL, dst_ip TEXT NOT NULL, "
         "message TEXT NOT NULL, evidence_json TEXT NOT NULL, suppressed_reason TEXT)")


def iso(when):
    return when.isoformat(timespec="microseconds").replace("+00:00", "Z")


class Store:
    """A made-up managed evidence folder: segments and the catalog that names them."""

    def __init__(self, home):
        home.chmod(0o700)
        self.home, self.root, self.entries, self.count = home, managed.folder(home), [], 0
        self.root.mkdir(mode=0o700, parents=True)
        self.save()

    def segment(self, detections=1, *, state="closed", category="packets", created=NOW - timedelta(hours=2),
                rule="PORT_SCAN", suppressed=(), journal="WAL", **extra):
        """A segment with `detections` rows, sealed as the HUD seals one: one file, no sidecars."""
        self.count += 1
        name = f"{self.count:032x}"
        path = self.root / f"{name}.db"
        connection = sqlite3.connect(path)
        connection.execute(f"PRAGMA journal_mode={journal}")
        connection.execute(TABLE)
        for n in range(detections):
            connection.execute(
                "INSERT INTO detections (detected_at, rule_id, severity, src_ip, dst_ip, message, evidence_json, "
                "suppressed_reason) VALUES (?, ?, 'HIGH', ?, ?, ?, '{}', ?)",
                (iso(created + timedelta(minutes=n)), rule, ATTACKER, HOST, f"placeholder {self.count}.{n + 1}",
                 "placeholder" if n + 1 in suppressed else None))
        connection.commit()
        connection.close()
        path.chmod(0o600)
        info = path.stat()
        entry = dict(category=category, kind="core", state=state, id=name, path=f"{name}.db", dev=info.st_dev,
                     ino=info.st_ino, records=detections, created_at=iso(created), first_at=iso(created),
                     last_at=iso(created), legacy=False) | extra
        self.entries.append(entry)
        self.save()
        return entry

    def save(self, raw=None):
        path = self.root / managed.CATALOG
        path.write_bytes(raw if raw is not None else json.dumps(dict(version=1, policy=None, entries=self.entries))
                         .encode())
        path.chmod(0o600)

    def read(self, cursor=None, now=NOW, **kw):
        return managed.read(cursor, now, home=self.home, **kw)

    def listing(self):
        return sorted((name, (self.root / name).stat().st_size, (self.root / name).stat().st_mtime_ns)
                      for name in os.listdir(self.root))


@pytest.fixture
def store(tmp_path):
    return Store(tmp_path)


def messages(rows):
    return [row[6] for _segment, row in rows]


# ------------------------------------------------------------------ what is read

def test_detections_of_sealed_packet_segments_are_read_once_oldest_segment_first(store):
    later = store.segment(1, created=NOW - timedelta(hours=1))
    first = store.segment(2, created=NOW - timedelta(hours=3))
    rows, cursor, notes = store.read()
    assert messages(rows) == ["placeholder 2.1", "placeholder 2.2", "placeholder 1.1"] and notes == []
    assert [segment for segment, _ in rows] == [first["id"], first["id"], later["id"]]
    assert rows[0][1] == (1, iso(NOW - timedelta(hours=3)), "PORT_SCAN", "HIGH", ATTACKER, HOST, "placeholder 2.1",
                          "{}")
    assert cursor == dict(rows={}, done=[first["id"], later["id"]])
    assert store.read(cursor) == ([], cursor, []), "sealed and read to the end: not opened again"


def test_a_segment_sealed_since_the_last_pass_is_read_and_the_others_are_not_read_again(store):
    store.segment(1)
    _, cursor, _ = store.read()
    store.segment(2, created=NOW - timedelta(minutes=30))
    rows, cursor, _ = store.read(cursor)
    assert messages(rows) == ["placeholder 2.1", "placeholder 2.2"] and len(cursor["done"]) == 2


def test_a_suppressed_detection_is_not_read(store):
    store.segment(3, suppressed={2})
    assert messages(store.read()[0]) == ["placeholder 1.1", "placeholder 1.3"]


@pytest.mark.parametrize("state", ["open", "building", "deleting", "deleted"])
def test_only_a_sealed_segment_is_read(store, state):
    store.segment(1, state=state)
    assert store.read() == ([], dict(rows={}, done=[]), []), "being written, built or deleted: not a file at rest"


def test_a_segment_the_hud_was_stopped_in_is_not_read_and_that_is_said(store):
    store.segment(1, state="needs_review")
    store.segment(1)
    rows, _, notes = store.read()
    assert messages(rows) == ["placeholder 2.1"]
    assert notes == ["1 packet segments of the last 24 h are marked needs_review (the HUD was stopped while writing "
                     "them): their detections are not read"]


def test_other_evidence_and_legacy_databases_are_not_read(store):
    for category in ("packet_rollups", "findings", "network", "audit"):
        store.segment(1, category=category)
    store.segment(1, legacy=True)
    assert store.read()[0] == []


def test_a_segment_made_before_the_look_back_is_not_read(store):
    store.segment(1, created=NOW - timedelta(hours=25))
    recent = store.segment(1, created=NOW - timedelta(hours=23))
    rows, cursor, _ = store.read()
    assert messages(rows) == ["placeholder 2.1"] and cursor == dict(rows={}, done=[recent["id"]])
    # Once past the look-back it leaves the cursor too: the cursor holds a day of segments, not all of them.
    assert store.read(cursor, NOW + timedelta(hours=2))[1] == dict(rows={}, done=[])


def test_more_than_a_pass_takes_is_read_over_several_passes_none_twice(store):
    store.segment(3)
    store.segment(3, created=NOW - timedelta(hours=1))
    seen, cursor = [], None
    for expected in (4, 2, 0):
        rows, cursor, _ = store.read(cursor, limit=4)
        assert len(rows) == expected
        seen += messages(rows)
    assert seen == [f"placeholder {s}.{n}" for s in (1, 2) for n in (1, 2, 3)]
    assert len(cursor["done"]) == 2


def test_a_segment_read_exactly_to_the_limit_is_looked_at_once_more(store):
    entry = store.segment(2)
    rows, cursor, _ = store.read(limit=2)
    assert len(rows) == 2 and cursor == dict(rows={entry["id"]: 2}, done=[]), "there may be more"
    assert store.read(cursor, limit=2) == ([], dict(rows={}, done=[entry["id"]]), [])


# ------------------------------------------------------------------ nothing is written, and no lock is taken

def test_reading_writes_nothing_and_makes_no_file(store):
    store.segment(2)
    store.segment(1, journal="DELETE")
    before = store.listing()
    assert len(store.read()[0]) == 3
    assert store.listing() == before, "no -wal, -shm or -journal beside a segment; no file touched"


def test_a_segment_is_read_while_another_connection_holds_it_locked(store):
    # A reader that took a lock would be refused here, and would be in the way of whoever holds it. This one is
    # not: it reads the file as it is. That is only right for a file nobody writes, hence sealed segments only.
    entry = store.segment(2, journal="DELETE")
    holder = sqlite3.connect(store.root / entry["path"])
    try:
        holder.execute("BEGIN EXCLUSIVE")
        with pytest.raises(sqlite3.OperationalError, match="locked"):
            sqlite3.connect(f"file:{store.root / entry['path']}?mode=ro", uri=True, timeout=0).execute(
                "SELECT count(*) FROM detections").fetchall()
        assert len(store.read()[0]) == 2
    finally:
        holder.rollback()
        holder.close()


def test_a_segment_that_changes_while_it_is_read_is_left_for_the_next_pass(store, monkeypatch):
    entry = store.segment(2)
    real, calls = managed._identity, []

    def changed(descriptor):
        calls.append(1)
        found = real(descriptor)
        return found if len(calls) == 1 else (*found[:3], found[3] + 1)
    monkeypatch.setattr(managed, "_identity", changed)
    rows, cursor, notes = store.read()
    assert rows == [] and cursor == dict(rows={}, done=[])
    assert notes == [f"segment {entry['id'][:12]} was not read: changed while it was read"]
    monkeypatch.setattr(managed, "_identity", real)
    assert len(store.read(cursor)[0]) == 2


def test_a_segment_whose_write_ahead_log_is_not_empty_is_not_taken_for_sealed(store):
    # The HUD empties the log when it seals. One with frames in it means the file alone is not the whole segment.
    entry = store.segment(2)
    wal = store.root / (entry["path"] + "-wal")
    wal.write_bytes(b"")
    wal.chmod(0o600)
    assert len(store.read()[0]) == 2, "an empty log, as the HUD's own readers leave beside a sealed segment"
    wal.write_bytes(b"placeholder")
    rows, cursor, notes = store.read()
    assert rows == [] and cursor == dict(rows={}, done=[])
    assert notes == [f"segment {entry['id'][:12]} was not read: has a write-ahead log that is not empty, so it is "
                     "not sealed"]


# ------------------------------------------------------------------ what is refused

def test_tests_see_no_evidence_of_this_machine_unless_they_give_a_home(tmp_path):
    assert managed.HOME is not None and not managed.kept()
    with pytest.raises(managed.ManagedError, match="no managed evidence at"):
        managed.read(None, NOW)


def test_without_a_catalog_there_is_nothing_to_read(tmp_path, store):
    assert managed.kept(store.home) is True and managed.kept(tmp_path / "elsewhere") is False
    (store.root / managed.CATALOG).unlink()
    with pytest.raises(managed.ManagedError, match="no managed evidence catalog"):
        store.read()
    with pytest.raises(managed.ManagedError, match="no managed evidence at"):
        managed.read(None, NOW, home=tmp_path / "elsewhere")


@pytest.mark.parametrize("raw, reason", [
    (b"not json", "not valid JSON"),
    (b"[]", "not one this version reads"),
    (json.dumps(dict(version=2, entries=[])).encode(), "not one this version reads"),
    (json.dumps(dict(version=1, entries={})).encode(), "not one this version reads"),
])
def test_a_catalog_that_is_not_the_huds_is_refused(store, raw, reason):
    store.save(raw)
    with pytest.raises(managed.ManagedError, match=reason):
        store.read()


def test_a_catalog_nested_past_pythons_limit_is_not_valid_json(store, json_past_limit):
    # json.loads raises RecursionError, not ValueError, for a catalog nested this deep.
    store.save(json_past_limit.encode())
    with pytest.raises(managed.ManagedError, match="not valid JSON"):
        store.read()


def test_a_folder_others_can_enter_is_refused(store):
    store.segment(1)
    store.root.chmod(0o755)
    with pytest.raises(managed.ManagedError, match="not a private folder of this account"):
        store.read()


def test_a_catalog_that_is_a_link_is_refused(store, tmp_path):
    real = tmp_path / "real.json"
    real.write_text(json.dumps(dict(version=1, entries=[])))
    (store.root / managed.CATALOG).unlink()
    (store.root / managed.CATALOG).symlink_to(real)
    with pytest.raises(managed.ManagedError, match="could not be opened"):
        store.read()


def test_a_segment_that_is_not_the_registered_file_is_not_read_and_the_others_are(store, tmp_path):
    replaced = store.segment(1)
    store.segment(1, created=NOW - timedelta(hours=1))
    path = store.root / replaced["path"]
    # The original is moved aside, not deleted: a deleted file's inode may be given to the very next file made, and
    # the copy would then be the registered file after all.
    aside = tmp_path / "moved-aside.db"
    path.rename(aside)
    path.write_bytes(aside.read_bytes())        # the same content under the same name: another file
    path.chmod(0o600)
    assert path.stat().st_ino != replaced["ino"] == aside.stat().st_ino
    rows, cursor, notes = store.read()
    assert messages(rows) == ["placeholder 2.1"]
    assert notes == [f"segment {replaced['id'][:12]} was not read: is not the file the catalog registered"]
    assert replaced["id"] not in cursor["done"]


def test_a_segment_others_can_read_a_link_or_a_missing_one_is_not_read(store, tmp_path):
    loose, linked, gone = store.segment(1), store.segment(1), store.segment(1)
    (store.root / loose["path"]).chmod(0o644)
    target = tmp_path / "elsewhere.db"
    (store.root / linked["path"]).rename(target)
    (store.root / linked["path"]).symlink_to(target)
    (store.root / gone["path"]).unlink()
    rows, cursor, notes = store.read()
    assert rows == [] and cursor["done"] == [] and len(notes) == 3
    assert all(note.startswith("segment ") and "was not read: EVIDENCE:" in note for note in notes)


@pytest.mark.parametrize("change", [dict(id="../../etc/passwd"), dict(path="other.db"), dict(dev="1"), dict(ino=-1),
                                    dict(created_at="yesterday")])
def test_a_catalog_entry_that_is_not_well_formed_is_not_used(store, change):
    store.segment(1)
    store.entries[0].update(change)
    store.save()
    rows, _, notes = store.read()
    assert rows == [] and notes == ["1 catalog entries for packet segments could not be used"]


def test_a_file_that_is_not_a_segment_is_not_read(store):
    entry = store.segment(1)
    path = store.root / entry["path"]
    connection = sqlite3.connect(path)
    connection.execute("DROP TABLE detections")
    connection.commit()
    connection.close()
    info = path.stat()
    entry.update(dev=info.st_dev, ino=info.st_ino)
    store.save()
    rows, _, notes = store.read()
    assert rows == [] and len(notes) == 1 and "no such table" in notes[0]


# ------------------------------------------------------------------ the response engine

@pytest.fixture
def engine(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setattr(managed, "HOME", str(home))
    monkeypatch.chdir(tmp_path)
    store = Store(home)
    policy = tmp_path / "policy.toml"
    re_.write_default_policy(policy)
    default = policy.read_text()
    policy.write_text(only_web(default, audit_db="managed", web_scan=False))
    return dict(policy=policy, ledger=tmp_path / "ledger.jsonl", state=tmp_path / "state.json", store=store,
                default=default)


def run(engine, now=NOW):
    return re_.run(policy_path=engine["policy"], ledger=engine["ledger"], state_path=engine["state"],
                   protected=set(), now=now)


def test_respond_init_writes_managed_where_a_hud_keeps_evidence_and_no_database_is_here(engine, tmp_path):
    assert 'audit_db = "managed"' in engine["default"]
    assert re_.load_policy(engine["policy"]).sources["audit_db"] == "managed"
    # A database in the folder it is run from is the store, as before: `megalodon run` started here writes it.
    (tmp_path / "data").mkdir()
    (tmp_path / "data" / "megalodon.db").write_bytes(b"")
    re_.write_default_policy(tmp_path / "here.toml")
    assert re_.load_policy(tmp_path / "here.toml").sources["audit_db"] == str(tmp_path / "data" / "megalodon.db")


def test_respond_init_writes_the_database_path_where_no_hud_keeps_evidence(tmp_path, monkeypatch):
    monkeypatch.setattr(managed, "HOME", str(tmp_path / "home"))
    monkeypatch.chdir(tmp_path)
    re_.write_default_policy(tmp_path / "policy.toml")
    assert re_.load_policy(tmp_path / "policy.toml").sources["audit_db"] == str(tmp_path / "data" / "megalodon.db")


def test_the_engine_decides_a_sealed_segments_detections_once(engine):
    engine["store"].segment(2, created=NOW - timedelta(hours=2))
    result = run(engine)
    assert result["signals"] == 2 and result["gaps"] == []
    assert {row["rule_id"] for row in result["latest"]} == {"PORT_SCAN"} and result["decisions"] >= 1
    state = json.loads(Path(engine["state"]).read_text())
    assert state["managed_cursor"] == dict(rows={}, done=[f"{1:032x}"]) and "cursor" not in state
    again = run(engine, NOW + timedelta(minutes=5))
    assert again["signals"] == 0 and again["gaps"] == []


def test_a_signal_is_named_by_its_segment_and_row_and_carries_the_attackers_address(engine, monkeypatch):
    engine["store"].segment(1)
    engine["store"].segment(1, created=NOW - timedelta(hours=1))
    signals, _, notes = re_.managed_signals(None, NOW)
    assert [signal.key for signal in signals] == [f"network:{1:032x}"[:20] + ":1", f"network:{2:032x}"[:20] + ":1"]
    assert notes == [] and all(signal.source == "network" and signal.rule_id == "PORT_SCAN" for signal in signals)
    assert all(signal.entities["address"] == {ATTACKER} for signal in signals)


def test_the_engines_gaps_say_what_was_not_read(engine):
    engine["store"].segment(1, state="needs_review")
    [gap] = run(engine)["gaps"]
    assert gap.startswith("network: 1 packet segments of the last 24 h are marked needs_review")
    (engine["store"].root / managed.CATALOG).unlink()
    [gap] = run(engine)["gaps"]
    assert gap.startswith("network: no managed evidence catalog at ")


def test_a_policy_naming_a_database_that_is_not_there_is_told_of_the_huds_evidence(engine, tmp_path):
    engine["policy"].write_text(only_web(engine["default"], audit_db=str(tmp_path / "data" / "megalodon.db"),
                                         web_scan=False))
    [gap] = run(engine)["gaps"]
    assert gap == (f"network: no audit store at {tmp_path / 'data' / 'megalodon.db'}. A HUD keeps managed evidence "
                   'for this account: set audit_db = "managed" in the response policy to read its findings')


# ------------------------------------------------------------------ the HUD's own storage

@pytest.fixture
def hud(tmp_path):
    from megalodon.config import Settings
    from megalodon.evidence_storage import GIB, EvidenceStorage
    tmp_path.chmod(0o700)
    stamp = [NOW.timestamp()]
    manager = EvidenceStorage(Settings(db_path=tmp_path / "old.db"), home=tmp_path, clock=lambda: stamp[0],
                              monotonic=lambda: stamp[0], segment_bytes=65536)
    manager.apply(manager.preview(dict(profile="home", retention_days=14, cap_bytes=20 * GIB))["preview_id"])
    manager.test_clock = stamp
    yield manager
    manager.close()


def record(hud, writer, run_id, message, rule="PORT_SCAN"):
    from megalodon.models import ActionRecord, DetectionResult, PacketEvent
    at = datetime.fromtimestamp(hud.clock(), timezone.utc)
    writer.record_event_bundle(PacketEvent(at, ATTACKER, HOST, "TCP", 40000, 22),
                               [DetectionResult(at, rule, "HIGH", ATTACKER, HOST, message)],
                               [ActionRecord(at, "alert", ATTACKER, "not_attempted", "placeholder")], run_id=run_id)


def at(hud):
    return datetime.fromtimestamp(hud.clock(), timezone.utc)


def test_a_detection_the_hud_recorded_is_read_once_its_segment_is_sealed_and_not_before(hud):
    writer = hud.packet_writer()
    run_id = writer.start_ingestion_run("jsonl")
    record(hud, writer, run_id, "placeholder first")
    assert managed.read(None, at(hud), home=hud.home) == ([], dict(rows={}, done=[]), []), "still being written"
    writer.rotate()                                                     # the HUD seals it, as it does each hour
    rows, cursor, notes = managed.read(None, at(hud), home=hud.home)
    [(segment, row)] = rows
    assert notes == [] and row[2:7] == ("PORT_SCAN", "HIGH", ATTACKER, HOST, "placeholder first")
    assert cursor == dict(rows={}, done=[segment])
    writer.close()


def test_reading_leaves_the_huds_store_as_it_was_and_the_hud_goes_on_recording(hud):
    writer = hud.packet_writer()
    run_id = writer.start_ingestion_run("jsonl")
    record(hud, writer, run_id, "placeholder first")
    writer.rotate()
    root = managed.folder(hud.home)
    before = sorted((name, (root / name).stat().st_size) for name in os.listdir(root))
    catalog = (root / managed.CATALOG).read_bytes()
    _, cursor, _ = managed.read(None, at(hud), home=hud.home)
    assert sorted((name, (root / name).stat().st_size) for name in os.listdir(root)) == before
    assert (root / managed.CATALOG).read_bytes() == catalog
    # The HUD checks every registered file's identity and sidecars before it uses one: nothing is in its way.
    for entry in hud._catalog["entries"]:
        hud._size(entry)
    # It records, seals and is read again: only what is new.
    hud.test_clock[0] += 60
    run_id = writer.start_ingestion_run("jsonl")
    record(hud, writer, run_id, "placeholder second")
    writer.rotate()
    rows, cursor, notes = managed.read(cursor, at(hud), home=hud.home)
    assert [row[6] for _segment, row in rows] == ["placeholder second"] and notes == [] and len(cursor["done"]) == 2
    writer.close()
