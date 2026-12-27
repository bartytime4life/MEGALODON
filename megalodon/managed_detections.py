"""Network detections from the installed HUD's managed evidence, read from outside the HUD.

The HUD does not keep one database. It records into segments under ``~/.local/share/megalodon/evidence``: a new SQLite
file about every hour, each listed in ``catalog.json``, all owned by the HUD under a lease no other process can hold
(``evidence_storage``). The response engine runs as another process, so it reads them here, and it reads only the
segments the HUD has sealed:

* A sealed segment is never written again. It is read as an immutable file: no lock is taken, no ``-wal`` or
  ``-shm`` file is made beside it, and nothing the HUD does can wait on this reader or be refused because of it.
* The segment being written is not read. A reader of it holds a read mark in its write-ahead log, and the HUD's
  checkpoint when it seals a segment is refused while one is held (``EvidenceStorage._checkpoint``): a reader stalled
  at that moment would fail the HUD's rotation. So a detection reaches the response engine when its segment is
  sealed, up to an hour after it was made.
* A segment the HUD was stopped in (``needs_review``) is not read either, and that is said.

Nothing here writes: not the catalog, not a segment, not the lease. Each file is opened as the HUD's own readers
open it (owner-private folder, no symlink followed, a regular file of this account) and must be the file the catalog
registered, before and after it is read.
"""
from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timedelta
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import time
from typing import Any

NAME = "managed"                        # the `audit_db` value that selects this source
FOLDER = ".local/share/megalodon/evidence"
HOME: str | None = None                 # whose evidence: None is this account's home, where the HUD keeps it
CATALOG = "catalog.json"
MAX_CATALOG_BYTES = 16 * 1024 * 1024    # as the HUD bounds it
MAX_ENTRIES = 16384
MAX_SEGMENTS = 2048                     # sealed segments followed at once: a day of them at one every 42 seconds
QUERY_SECONDS = 2.0
_ID = re.compile(r"[a-f0-9]{32}")
_QUERY = ("SELECT id, detected_at, rule_id, severity, src_ip, dst_ip, message, evidence_json FROM detections "
          "WHERE id > ? AND suppressed_reason IS NULL ORDER BY id LIMIT ?")


class ManagedError(Exception):
    """The managed evidence could not be read at all."""


def folder(home: str | os.PathLike | None = None) -> Path:
    return Path(home if home is not None else HOME if HOME is not None else Path.home()) / FOLDER


def kept(home: str | os.PathLike | None = None) -> bool:
    """Whether a HUD keeps managed evidence for this account: its catalog is there."""
    try:
        return stat.S_ISREG((folder(home) / CATALOG).lstat().st_mode)
    except OSError:
        return False


def _when(value: Any) -> datetime | None:
    if type(value) is not str or len(value) > 40:
        return None
    try:
        stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return stamp if stamp.tzinfo is not None else None


def _catalog(directory: int, root: Path) -> list[dict[str, Any]]:
    """The catalog's entries, read once through the folder already opened. The HUD replaces the file whole, so what
    is read is one saved version of it."""
    try:
        descriptor = os.open(CATALOG, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory)
    except FileNotFoundError:
        raise ManagedError(f"no managed evidence catalog at {root / CATALOG}: no HUD has recorded for this account. "
                           "Set audit_db to the database `megalodon run` writes, or to \"\" to turn this off") from None
    except OSError as exc:
        raise ManagedError(f"the managed evidence catalog could not be opened: {exc}") from None
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid():
            raise ManagedError("the managed evidence catalog is not a file of this account")
        if info.st_size > MAX_CATALOG_BYTES:
            raise ManagedError("the managed evidence catalog is larger than its limit")
        with os.fdopen(os.dup(descriptor), "rb") as handle:
            raw = handle.read(MAX_CATALOG_BYTES + 1)
    finally:
        os.close(descriptor)
    try:
        value = json.loads(raw)
    except (ValueError, RecursionError):
        raise ManagedError("the managed evidence catalog is not valid JSON") from None
    entries = value.get("entries") if type(value) is dict else None
    if type(value) is not dict or value.get("version") != 1 or type(entries) is not list or len(entries) > MAX_ENTRIES:
        raise ManagedError("the managed evidence catalog is not one this version reads")
    return entries


def _identity(descriptor: int) -> tuple[int, int, int, int]:
    info = os.fstat(descriptor)
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns


def _rows(directory: int, root: Path, entry: dict[str, Any], after: int, limit: int) -> list[tuple]:
    """Detections of one sealed segment with an id above `after`, oldest first. Raises what `sealed` does."""
    with sealed(directory, root, entry) as connection:
        return connection.execute(_QUERY, (after, limit)).fetchall()


def recorded(home: str | os.PathLike | None = None) -> list[tuple[datetime, datetime]]:
    """The first and last packet time of each packet segment the catalog lists, the one being written included, as the
    HUD last saved it. Only the catalog is read. Raises ManagedError when there is none, or it cannot be used."""
    from .storage import StorageSchemaError, _open_private_directory
    root = folder(home)
    if os.name != "posix":
        raise ManagedError("managed evidence is kept by the Linux HUD only")
    try:
        directory = _open_private_directory(root, create=False, prefix="EVIDENCE")
    except StorageSchemaError as exc:
        raise ManagedError(f"no managed evidence could be opened at {root} ({exc})") from None
    try:
        entries = _catalog(directory, root)
    finally:
        os.close(directory)
    times = [(_when(entry.get("first_at")), _when(entry.get("last_at"))) for entry in entries
             if type(entry) is dict and entry.get("category") == "packets"]
    return [(first, last) for first, last in times if first and last]


@contextmanager
def sealed(directory: int, root: Path, entry: dict[str, Any]) -> Iterator[sqlite3.Connection]:
    """One sealed segment, open to read. Raises ManagedError when the file is not the one the catalog registered, or
    changed while it was read; StorageSchemaError when it is not a private file of this account; sqlite3.Error when
    it cannot be read as a segment."""
    from .storage import _anchored_database_path, _open_private_database, _validate_connection_path
    path = root / (entry["id"] + ".db")
    descriptor, _ = _open_private_database(path, directory, writable=False, create=False, prefix="EVIDENCE")
    try:
        before = _identity(descriptor)
        if before[:2] != (entry["dev"], entry["ino"]):
            raise ManagedError("is not the file the catalog registered")
        # The HUD empties a segment's write-ahead log when it seals it, so the file alone is the whole segment. A
        # log with anything in it means that is not so here, and the file alone would be read short.
        try:
            unfinished = os.stat(path.name + "-wal", dir_fd=directory, follow_symlinks=False).st_size > 0
        except FileNotFoundError:
            unfinished = False
        if unfinished:
            raise ManagedError("has a write-ahead log that is not empty, so it is not sealed")
        anchored = _anchored_database_path(descriptor, path, "EVIDENCE")
        # immutable: the file is read as it is. No lock is taken on it and no -wal or -shm is opened or made, so
        # this reader cannot hold up, or be seen by, anything the HUD does. That is only right for a file nobody
        # writes, which is why only sealed segments are read, and why its identity is compared again afterwards.
        connection = sqlite3.connect(f"{anchored.as_uri()}?mode=ro&immutable=1&cache=private", uri=True, timeout=0)
        try:
            _validate_connection_path(connection, path, "EVIDENCE", anchor=anchored)
            deadline = time.monotonic() + QUERY_SECONDS
            connection.set_progress_handler(lambda: int(time.monotonic() > deadline), 1000)
            yield connection
        finally:
            connection.close()
        if _identity(descriptor) != before:
            raise ManagedError("changed while it was read")
    finally:
        os.close(descriptor)


def read(cursor: dict[str, Any] | None, now: datetime, *, home: str | os.PathLike | None = None,
         limit: int = 5000, hours: int = 24) -> tuple[list[tuple[str, tuple]], dict[str, Any], list[str]]:
    """Detections not read before, from the sealed packet segments made within `hours`.

    Returns ([(segment id, row)], the new cursor, notes on what could not be read). A row is (id, detected_at,
    rule_id, severity, src_ip, dst_ip, message, evidence_json), as the single audit store gives it. The cursor
    holds the sealed segments still within `hours` that are read to their end, and the last row read of any that
    is not.

    Raises ManagedError when there is no catalog, or it cannot be used.
    """
    from .storage import StorageSchemaError, _open_private_directory
    if os.name != "posix":
        raise ManagedError("managed evidence is kept by the Linux HUD only")
    root = folder(home)
    try:
        directory = _open_private_directory(root, create=False, prefix="EVIDENCE")
    except StorageSchemaError as exc:
        if str(exc).endswith(":NO_DIRECTORY"):
            raise ManagedError(f"no managed evidence at {root}: no HUD has recorded for this account. Set audit_db to "
                               "the database `megalodon run` writes, or to \"\" to turn this off") from None
        raise ManagedError(f"the managed evidence folder is not a private folder of this account ({exc})") from None
    try:
        entries = _catalog(directory, root)
        since = now - timedelta(hours=hours)
        sealed, unusable, held = [], 0, 0
        for entry in entries:
            if type(entry) is not dict or entry.get("category") != "packets" or entry.get("legacy"):
                continue
            created = _when(entry.get("created_at"))
            if created is None or created < since:
                unusable += created is None
                continue
            if entry.get("state") == "needs_review":
                held += 1
            if entry.get("state") != "closed":
                continue        # being written, being built or being deleted: not a file nobody writes
            if (type(entry.get("id")) is not str or not _ID.fullmatch(entry["id"])
                    or entry.get("path") != entry["id"] + ".db"
                    or any(type(entry.get(key)) is not int or entry[key] < 0 for key in ("dev", "ino"))):
                unusable += 1
                continue
            sealed.append((created, entry["id"], entry))
        sealed.sort(key=lambda item: item[:2])
        notes = []
        if len(sealed) > MAX_SEGMENTS:
            notes.append(f"{len(sealed) - MAX_SEGMENTS} sealed segments of the last {hours} h were left out, the "
                         f"oldest (more than {MAX_SEGMENTS})")
            sealed = sealed[-MAX_SEGMENTS:]
        if unusable:
            notes.append(f"{unusable} catalog entries for packet segments could not be used")
        if held:
            notes.append(f"{held} packet segments of the last {hours} h are marked needs_review (the HUD was stopped "
                         "while writing them): their detections are not read")
        previous = cursor if type(cursor) is dict else {}
        last = previous.get("rows") if type(previous.get("rows")) is dict else {}
        done = set(previous.get("done") if type(previous.get("done")) is list else ())
        new_last, new_done, found = {}, [], []
        for _created, name, entry in sealed:
            if name in done:
                new_done.append(name)
                continue
            after = last.get(name, 0)
            after = after if type(after) is int and after >= 0 else 0
            if len(found) < limit:
                try:
                    rows = _rows(directory, root, entry, after, limit - len(found))
                except (ManagedError, StorageSchemaError, sqlite3.Error, OSError) as exc:
                    # Kept for the next pass, from where it was: a segment deleted meanwhile leaves the catalog.
                    notes.append(f"segment {name[:12]} was not read: {exc}")
                else:
                    found += [(name, tuple(row)) for row in rows]
                    after = rows[-1][0] if rows else after
                    if len(found) < limit:
                        new_done.append(name)       # sealed, and read to its end: there is no more to come
                        continue
            if after:
                new_last[name] = after
        return found, dict(rows=new_last, done=new_done), notes
    finally:
        os.close(directory)
