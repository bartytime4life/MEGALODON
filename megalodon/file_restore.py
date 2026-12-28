"""Restore files the owner names, from a backup they approved, into a new private folder, and check them.

Three steps, each its own command under ``megalodon recovery files``:

``plan``     read the backup archive and write down exactly which files would come back (name, size, SHA-256).
             Nothing is restored. It prints the plan's own SHA-256.
``restore``  the owner approves that exact plan by giving its SHA-256. The files are written to a folder that did
             not exist before, then read back from disk and compared with the plan.
``verify``   compare any folder with the plan, read-only: the restored copy, or ``/`` once the owner has put the
             files back.

A plan and a restore both need the backup and restore-test receipts that `backup_evidence` verifies against the
owner's pinned trust record, and an archive whose SHA-256 is the one in those receipts. The archive is parsed only
after that digest matches.

No live file is ever replaced: the destination must be new and its parent readable by this account only, so
/etc and other system folders are refused. Restored files get mode 600 and this account's ownership; the mode and
owner in the backup are recorded in the plan for whoever puts them back. ``restore_eligible`` stays false: evidence
that a backup works is not advice to go back to it. A restore that fails part-way is kept and named, never deleted.
"""
from __future__ import annotations

from collections.abc import Iterator
from datetime import datetime, timezone
from hashlib import sha256
import json
import lzma
import os
from pathlib import Path
import re
import stat
import tarfile
from typing import Any
import zlib

from . import backup_evidence
from .host_security import pairs
from .storage import StorageSchemaError, _open_private_directory

PLAN_SCHEMA = "megalodon-file-restore-plan-v1"
RECEIPT_SCHEMA = "megalodon-file-restore-receipt-v1"
VERIFY_SCHEMA = "megalodon-file-restore-check-v1"
MAX_FILES = 200
MAX_FILE_BYTES = 1024**3
MAX_TOTAL_BYTES = 4 * 1024**3
MAX_MEMBERS = 5_000_000
MAX_PLAN_BYTES = 1024**2
MAX_NAME_BYTES = 4096
FREE_RESERVE_BYTES = 16 * 1024**2
CHUNK = 1024**2
BOUND = ("backup_id", "source_id", "test_id", "artifact_sha256")       # what a plan shares with the evidence
_PLAN_FIELDS = frozenset(("schema", "created_at", "files", *BOUND))
_FILE_FIELDS = frozenset(("name", "size", "sha256", "mode", "uid", "gid"))
_HEX = re.compile(r"[0-9a-f]{64}")
_DIRECTORY = (os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
              | getattr(os, "O_CLOEXEC", 0))
_FILE = (os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
         | getattr(os, "O_CLOEXEC", 0))


class RestoreError(ValueError):
    """The request is refused; the message says why."""


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _name(value: str) -> str:
    """A file's place below the backup's root: no leading slash or ``./``, and nothing that climbs out."""
    parts = value.split("/")
    while parts and parts[0] in ("", "."):
        parts.pop(0)
    if not parts or any(part in ("", ".", "..") or "\0" in part for part in parts):
        raise RestoreError(f"{value!r} is not a plain file path")
    try:
        if len("/".join(parts).encode()) > MAX_NAME_BYTES:
            raise RestoreError("a file path is too long")
    except UnicodeEncodeError:
        raise RestoreError(f"{value!r} is not a UTF-8 file path") from None
    return "/".join(parts)


def _names(values: list[str]) -> list[str]:
    names = sorted({_name(value) for value in values})
    if not 0 < len(names) <= MAX_FILES:
        raise RestoreError(f"name 1 to {MAX_FILES} files")
    known = set(names)
    for name in names:
        parts = name.split("/")
        if any("/".join(parts[:count]) in known for count in range(1, len(parts))):
            raise RestoreError(f"{name!r} lies below another file in the list")
    return names


def _evidence(home: Path, now: datetime | None) -> dict[str, Any]:
    value = backup_evidence.snapshot(home, now=now)
    if value["state"] != "verified_external_evidence":
        raise RestoreError(f"no verified backup and restore-test evidence ({value['reason']}); "
                           "see docs/host-backup-evidence.md")
    return value


def _private_parent(path: Path, what: str) -> int:
    if not path.is_absolute() or ".." in path.parts or not path.name:
        raise RestoreError(f"the {what} needs a full path without ..")
    try:
        descriptor = _open_private_directory(path.parent, create=False, prefix="FILE_RESTORE")
    except StorageSchemaError:
        raise RestoreError(f"the folder holding the {what} must exist and be open to this account only "
                           "(chmod 700), below folders others cannot change") from None
    if descriptor is None:
        raise RestoreError("restoring files needs Linux or macOS")
    return descriptor


def _identity(info: os.stat_result) -> tuple[int, ...]:
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _open_archive(path: Path, expected: str) -> tuple[Any, tuple[int, ...]]:
    """The archive as an open stream, once its whole content has the digest the evidence names."""
    try:
        descriptor = os.open(path, _FILE)
    except OSError as exc:
        raise RestoreError(f"the archive cannot be opened: {exc.strerror}") from None
    stream = os.fdopen(descriptor, "rb")
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode):
            raise RestoreError("the archive is not a regular file")
        if before.st_uid not in (0, os.geteuid()) or before.st_mode & 0o022:
            raise RestoreError("the archive can be changed by other accounts; use a copy only you can write to")
        digest = sha256()
        while chunk := stream.read(CHUNK):
            digest.update(chunk)
        if digest.hexdigest() != expected:
            raise RestoreError("the archive is not the one in the verified evidence (its SHA-256 differs)")
        stream.seek(0)
        return stream, _identity(before)
    except BaseException:
        stream.close()
        raise


def _members(stream: Any) -> Iterator[tuple[tarfile.TarFile, tarfile.TarInfo]]:
    """Every entry of a plain, gzip, bzip2 or xz tar, in order."""
    try:
        with tarfile.open(fileobj=stream, mode="r:*") as archive:
            count = 0
            while (member := archive.next()) is not None:
                count += 1
                if count > MAX_MEMBERS:
                    raise RestoreError(f"the archive holds more than {MAX_MEMBERS} entries")
                yield archive, member
                archive.members.clear()                  # not needed again; keeps memory flat
    except (tarfile.TarError, EOFError, zlib.error, lzma.LZMAError) as exc:
        raise RestoreError(f"the archive cannot be read as a tar file ({type(exc).__name__})") from None


def _pieces(archive: tarfile.TarFile, member: tarfile.TarInfo) -> Iterator[bytes]:
    source = archive.extractfile(member)
    if source is None:
        raise RestoreError(f"{member.name!r} has no content in the archive")
    with source:
        while chunk := source.read(CHUNK):
            yield chunk


def make_plan(archive: Path, names: list[str], *, home: Path, now: datetime | None = None) -> dict[str, Any]:
    """What restoring `names` would bring back. Reads the archive; writes nothing."""
    wanted = set(_names(names))
    evidence = _evidence(home, now)
    stream, identity = _open_archive(archive, evidence["artifact_sha256"])
    files: dict[str, dict[str, Any]] = {}
    total = 0
    with stream:
        for tar, member in _members(stream):
            try:
                name = _name(member.name)
            except RestoreError:
                continue                                 # such an entry can never be asked for
            if name not in wanted:
                continue
            if name in files:
                raise RestoreError(f"{name!r} is in the archive more than once, so which one to restore is unclear")
            if not member.isreg():
                raise RestoreError(f"{name!r} is not a regular file in the archive (a folder, link or device); "
                                   "name the files themselves")
            total += member.size
            if member.size > MAX_FILE_BYTES or total > MAX_TOTAL_BYTES:
                raise RestoreError(f"{name!r} is over the limit of 1 GiB a file and 4 GiB in all")
            digest = sha256()
            size = 0
            for chunk in _pieces(tar, member):
                digest.update(chunk)
                size += len(chunk)
            if size != member.size:
                raise RestoreError(f"{name!r} is cut short in the archive")
            files[name] = dict(name=name, size=size, sha256=digest.hexdigest(),
                               mode=f"{member.mode & 0o7777:04o}", uid=member.uid, gid=member.gid)
        if _identity(os.fstat(stream.fileno())) != identity:
            raise RestoreError("the archive changed while it was read")
    if missing := sorted(wanted - set(files)):
        raise RestoreError(f"not in the archive: {', '.join(map(repr, missing[:5]))}"
                           + (f" and {len(missing) - 5} more" if len(missing) > 5 else ""))
    return dict(schema=PLAN_SCHEMA, created_at=_now(), files=[files[name] for name in sorted(files)],
                **{field: evidence[field] for field in BOUND})


def save_plan(plan: dict[str, Any], path: Path) -> str:
    """Write the plan to a new private file and return the SHA-256 that approves it."""
    raw = (json.dumps(plan, indent=2, sort_keys=True) + "\n").encode("ascii")
    if len(raw) > MAX_PLAN_BYTES:
        raise RestoreError("the plan is too large; name fewer files")
    parent = _private_parent(path, "plan")
    try:
        descriptor = os.open(path.name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600,
                             dir_fd=parent)
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
    except FileExistsError:
        raise RestoreError(f"{path} already exists; name a new file for the plan") from None
    finally:
        os.close(parent)
    return sha256(raw).hexdigest()


def read_plan(path: Path, approved: str) -> dict[str, Any]:
    """The plan at `path`, only if it is byte for byte the one whose SHA-256 the owner gave."""
    if not _HEX.fullmatch(approved):
        raise RestoreError("give the plan's SHA-256 as 64 lowercase hexadecimal characters")
    parent = _private_parent(path, "plan")
    try:
        with os.fdopen(os.open(path.name, _FILE, dir_fd=parent), "rb") as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise RestoreError(f"{path} is not a regular file")
            raw = stream.read(MAX_PLAN_BYTES + 1)
    except OSError as exc:
        raise RestoreError(f"{path} cannot be opened: {exc.strerror}") from None
    finally:
        os.close(parent)
    if sha256(raw).hexdigest() != approved:
        raise RestoreError("this is not the approved plan (its SHA-256 differs)")
    try:
        plan = json.loads(raw, object_pairs_hook=pairs) if len(raw) <= MAX_PLAN_BYTES else None
        usable = (type(plan) is dict and set(plan) == _PLAN_FIELDS and plan["schema"] == PLAN_SCHEMA
                  and all(type(plan[field]) is str for field in BOUND) and type(plan["files"]) is list
                  and all(type(row) is dict and set(row) == _FILE_FIELDS and type(row["name"]) is str
                          and type(row["size"]) is int and 0 <= row["size"] <= MAX_FILE_BYTES
                          and type(row["sha256"]) is str and _HEX.fullmatch(row["sha256"])
                          and type(row["mode"]) is str and re.fullmatch(r"[0-7]{4}", row["mode"])
                          and type(row["uid"]) is int and type(row["gid"]) is int for row in plan["files"])
                  and sum(row["size"] for row in plan["files"]) <= MAX_TOTAL_BYTES
                  and _names([row["name"] for row in plan["files"]]) == [row["name"] for row in plan["files"]])
    except (ValueError, RecursionError):
        usable = False
    if not usable:
        raise RestoreError(f"{path} does not hold a usable restore plan")
    return plan


def _open_below(root: int, name: str, *, create: bool = False) -> int:
    """Open `name` below the open folder `root`, following no link on the way. `create` makes a new private file."""
    *folders, last = name.split("/")
    current = os.dup(root)
    try:
        for folder in folders:
            if create:
                try:
                    os.mkdir(folder, 0o700, dir_fd=current)
                except FileExistsError:
                    pass                                 # made for an earlier file; a link still fails the open below
            below = os.open(folder, _DIRECTORY, dir_fd=current)
            os.close(current)
            current = below
        if create:
            return os.open(last, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600,
                           dir_fd=current)
        return os.open(last, _FILE, dir_fd=current)
    finally:
        os.close(current)


def _check(root: int, plan: dict[str, Any]) -> list[dict[str, Any]]:
    """Each planned file as it is on disk below `root` now."""
    rows = []
    for expected in plan["files"]:
        row = dict(name=expected["name"], state="unreadable", mode_as_backed_up=None, owner_as_backed_up=None)
        rows.append(row)
        try:
            with os.fdopen(_open_below(root, expected["name"]), "rb") as stream:
                info = os.fstat(stream.fileno())
                if not stat.S_ISREG(info.st_mode):
                    row["state"] = "not_a_regular_file"
                    continue
                row["mode_as_backed_up"] = f"{stat.S_IMODE(info.st_mode):04o}" == expected["mode"]
                row["owner_as_backed_up"] = (info.st_uid, info.st_gid) == (expected["uid"], expected["gid"])
                digest = sha256()
                size = 0
                if info.st_size == expected["size"]:
                    while size <= expected["size"] and (chunk := stream.read(CHUNK)):
                        digest.update(chunk)
                        size += len(chunk)
                same = size == expected["size"] == info.st_size and digest.hexdigest() == expected["sha256"]
                row["state"] = "matches" if same else "differs"
        except FileNotFoundError:
            row["state"] = "missing"
        except OSError:
            pass                                         # a link in the path, or no permission: stays unreadable
    return rows


def verify(plan_path: Path, approved: str, root: Path) -> dict[str, Any]:
    """Compare the planned files with what is below `root`. Read-only."""
    plan = read_plan(plan_path, approved)
    if not root.is_absolute():
        raise RestoreError("the folder to check needs a full path")
    try:
        descriptor = os.open(root, _DIRECTORY)
    except OSError as exc:
        raise RestoreError(f"{root} cannot be opened as a folder: {exc.strerror}") from None
    try:
        rows = _check(descriptor, plan)
    finally:
        os.close(descriptor)
    return dict(schema=VERIFY_SCHEMA, checked_at=_now(), backup_id=plan["backup_id"], plan_sha256=approved,
                root=str(root), files=rows, all_match=all(row["state"] == "matches" for row in rows),
                note="Compared with the approved plan only. A match means the file is as it was in the backup, not "
                     "that it is the newest version or was clean when it was backed up.")


def _write(archive: Any, plan: dict[str, Any], root: int) -> None:
    waiting = {row["name"]: row for row in plan["files"]}
    for tar, member in _members(archive):
        try:
            row = waiting.get(_name(member.name))
        except RestoreError:
            continue
        if row is None:
            continue
        if not member.isreg() or member.size != row["size"]:
            raise RestoreError(f"{row['name']!r} in the archive is not the file in the plan")
        digest = sha256()
        with os.fdopen(_open_below(root, row["name"], create=True), "wb") as target:
            for chunk in _pieces(tar, member):
                digest.update(chunk)
                target.write(chunk)
            target.flush()
            os.fsync(target.fileno())
        if digest.hexdigest() != row["sha256"]:
            raise RestoreError(f"{row['name']!r} in the archive is not the file in the plan")
        del waiting[row["name"]]
        if not waiting:
            return
    raise RestoreError("the archive no longer holds every planned file")


def restore(archive: Path, plan_path: Path, approved: str, destination: Path, *, home: Path,
            now: datetime | None = None) -> dict[str, Any]:
    """Write the approved plan's files to the new folder `destination` and read them back.

    Raises RestoreError while nothing has been written. Once the folder exists, the receipt says how it ended.
    """
    plan = read_plan(plan_path, approved)

    def admit() -> None:
        evidence = _evidence(home, now)
        if any(evidence[field] != plan[field] for field in BOUND):
            raise RestoreError("the verified evidence is for another backup or restore test than the plan; "
                               "make a new plan")

    admit()
    parent = _private_parent(destination, "new folder")
    try:
        stream, _ = _open_archive(archive, plan["artifact_sha256"])
        with stream:
            space = os.fstatvfs(parent)
            if space.f_bavail * space.f_frsize < sum(row["size"] for row in plan["files"]) + FREE_RESERVE_BYTES:
                raise RestoreError("there is not enough free space for these files")
            admit()                                      # reading a large archive takes a while: withdrawn since?
            try:
                os.mkdir(destination.name, 0o700, dir_fd=parent)
            except FileExistsError:
                raise RestoreError(f"{destination} already exists; name a new folder") from None
            except OSError as exc:
                raise RestoreError(f"{destination} cannot be created: {exc.strerror}") from None
            rows: list[dict[str, Any]] = []
            reason = None
            root = None
            try:
                root = os.open(destination.name, _DIRECTORY, dir_fd=parent)
                _write(stream, plan, root)
                rows = _check(root, plan)
                if any(row["state"] != "matches" for row in rows):
                    reason = "a restored file does not match the plan when read back"
                here, held = os.stat(destination.name, dir_fd=parent, follow_symlinks=False), os.fstat(root)
                if (here.st_dev, here.st_ino) != (held.st_dev, held.st_ino):
                    reason = "the new folder was moved or replaced during the restore"
            except RestoreError as exc:
                reason = str(exc)
            except OSError as exc:
                reason = f"writing failed: {exc.strerror or type(exc).__name__}"
            except KeyboardInterrupt:
                reason = "interrupted"
            finally:
                if root is not None:
                    os.close(root)
    finally:
        os.close(parent)
    return dict(schema=RECEIPT_SCHEMA, finished_at=_now(), status="failed" if reason else "completed", reason=reason,
                destination=str(destination), destination_state="incomplete_preserved" if reason else "verified",
                backup_id=plan["backup_id"], source_id=plan["source_id"], test_id=plan["test_id"],
                plan_sha256=approved, files_planned=len(plan["files"]),
                files=[dict(name=row["name"], state=row["state"]) for row in rows], live_files_changed=False,
                note="These are copies in a new folder with mode 600. Nothing on the running system was replaced. "
                     "The plan records each file's mode and owner in the backup.")
