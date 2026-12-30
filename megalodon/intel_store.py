"""Replaceable local metadata index. Only the explicit index command writes.

The snapshot is independent of the evidence ledger. Each transaction starts
from admitted references, so replay cannot multiply relationship weights.
"""

from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import sqlite3
import sys
from typing import ClassVar

from . import storage as sql
from .execution_boundary import require_effects_allowed
from .local_model_runtime import binding_failure

VERSION = 1
CAP = 16 * 1024**2
HOURS = 7 * 24
MAX_ROWS = 2048
# The aggregate index has no per-record version column. Never infer one.
SESSION_LABEL = "Zeek, unqualified producer (#445)"
KINDS = (
    "ip",
    "domain",
    "asn",
    "country",
    "device",
    "process",
    "service",
    "package",
    "cve",
    "tls_fingerprint",
    "certificate",
    "user_agent",
    "news_item",
    "rule",
)
SCHEMA = (
    """CREATE TABLE entities(
        id INTEGER PRIMARY KEY, kind TEXT NOT NULL CHECK(kind IN """
    + str(KINDS)
    + """),
        label TEXT NOT NULL CHECK(length(label) BETWEEN 1 AND 253), UNIQUE(kind,label))""",
    """CREATE TABLE sightings(
        id INTEGER PRIMARY KEY, entity INTEGER NOT NULL REFERENCES entities, hour INTEGER NOT NULL,
        count INTEGER NOT NULL CHECK(count>0), source TEXT NOT NULL, evidence_ref TEXT NOT NULL,
        UNIQUE(entity,source,evidence_ref))""",
    """CREATE TABLE relationships(
        subject INTEGER NOT NULL REFERENCES entities, object INTEGER NOT NULL REFERENCES entities,
        relation TEXT NOT NULL, first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL,
        weight INTEGER NOT NULL CHECK(weight>0), PRIMARY KEY(subject,object,relation))""",
    """CREATE TABLE baselines(
        entity INTEGER NOT NULL REFERENCES entities, source TEXT NOT NULL,
        observed_hours INTEGER NOT NULL, observations INTEGER NOT NULL, PRIMARY KEY(entity,source))""",
    """CREATE TABLE news_items(
        entity INTEGER PRIMARY KEY REFERENCES entities, title TEXT NOT NULL, publisher TEXT NOT NULL,
        day TEXT NOT NULL, url TEXT NOT NULL, identifiers TEXT NOT NULL)""",
    """CREATE TABLE stories(
        source TEXT PRIMARY KEY, first_hour INTEGER NOT NULL, last_hour INTEGER NOT NULL,
        observed_hours INTEGER NOT NULL, records INTEGER NOT NULL)""",
    """CREATE TABLE enrichments(
        id INTEGER PRIMARY KEY, entity INTEGER NOT NULL REFERENCES entities, fact TEXT NOT NULL,
        origin TEXT NOT NULL CHECK(origin IN ('rule','reference','owner','model')),
        source TEXT NOT NULL, version TEXT NOT NULL, confidence TEXT NOT NULL,
        created_at INTEGER NOT NULL, review_state TEXT NOT NULL
            CHECK(review_state IN ('proposed','accepted','rejected')),
        model_id TEXT, role TEXT, prompt_template_id TEXT, input_digest TEXT,
        CHECK((origin='model' AND review_state='proposed' AND model_id IS NOT NULL
            AND role IS NOT NULL AND prompt_template_id IS NOT NULL AND input_digest IS NOT NULL
            AND length(model_id) BETWEEN 1 AND 128 AND length(role) BETWEEN 1 AND 32
            AND length(prompt_template_id) BETWEEN 1 AND 128 AND length(input_digest)=64
            AND input_digest NOT GLOB '*[^a-f0-9]*')
          OR (origin<>'model' AND model_id IS NULL AND role IS NULL
            AND prompt_template_id IS NULL AND input_digest IS NULL)),
        UNIQUE(entity,origin,source,fact))""",
    """CREATE TABLE coverage(
        singleton INTEGER PRIMARY KEY CHECK(singleton=1), start INTEGER NOT NULL,
        end INTEGER NOT NULL, expires INTEGER NOT NULL, gaps TEXT NOT NULL, row_count INTEGER NOT NULL, revision TEXT NOT NULL)""",
)
MIGRATIONS = {1: SCHEMA}
GAPS = frozenset(
    {
        "closed_segments_only",
        "limited_window",
        "no_supported_rows",
        "unreadable_segment",
        "unsupported_record",
        "unqualified_zeek",
        "duplicate_session_record",
        "segment_limit",
        "row_limit",
        "news_unavailable",
        "inventory_unavailable",
        "kev_unavailable",
        "kev_subset",
        "epss_unavailable",
        "epss_partial_or_stale",
        "locations_unavailable",
        "incomplete_receipt",
        "unavailable_catalog",
    }
)


def path_for(home=None):
    return (Path.home() if home is None else Path(home)) / ".local/share/megalodon/intel/metadata.db"


def require_local():
    require_effects_allowed()
    if sys.platform != "linux" or os.getuid() == 0 or os.getuid() != os.geteuid():
        raise ValueError("Intel requires an ordinary Linux user")


def validate_schema(db):
    db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 65536)
    db.execute("PRAGMA trusted_schema=OFF")
    rows = db.execute("SELECT sql FROM sqlite_schema WHERE sql IS NOT NULL LIMIT 9").fetchall()
    if (
        db.execute("PRAGMA user_version").fetchone()[0] != VERSION
        or len(rows) != len(SCHEMA)
        or {r[0] for r in rows} != set(SCHEMA)
        or db.execute("PRAGMA page_size").fetchone()[0] * db.execute("PRAGMA page_count").fetchone()[0]
        > CAP
    ):
        raise sql.StorageSchemaError("INTEL:INCOMPATIBLE_SCHEMA")


def _initialize(db):
    """Version zero is admitted only for a new, exclusively created file."""
    db.execute("BEGIN IMMEDIATE")
    try:
        for version, statements in MIGRATIONS.items():
            for statement in statements:
                db.execute(statement)
            db.execute(f"PRAGMA user_version={version}")
        validate_schema(db)
        db.commit()
    except BaseException:
        db.rollback()
        raise


@contextmanager
def writer(path):
    require_local()
    path = sql._absolute_database_path(path, "INTEL")
    parent = sql._open_private_directory(path.parent, create=True, prefix="INTEL")
    fd = db = None
    try:
        fd, created = sql._open_private_database(
            path, parent, writable=True, create=True, normalize_writable_mode=False, prefix="INTEL"
        )

        def check():
            if not sql._path_matches_descriptor(path, fd) or not sql._path_matches_descriptor(
                path.parent, parent
            ):
                raise ValueError("Intel index identity changed")
            sql._validate_private_database_stat(os.fstat(fd), writable=False, prefix="INTEL")
            sql._validate_private_directory_stat(os.fstat(parent), "INTEL")
            sidecars = sql._validate_sqlite_sidecars(path, parent, writable=False, prefix="INTEL")
            sql.DashboardStore._validate_sidecar_state(sidecars)
            if created and db is None and sidecars:
                raise ValueError("Orphaned sidecars")
            if os.fstat(fd).st_size > CAP or any(
                os.stat(path.name + suffix, dir_fd=parent, follow_symlinks=False).st_size > CAP * 2
                for suffix in sidecars
            ):
                raise ValueError("Intel index capacity exceeded")

        check()
        anchored, anchor = sql._writable_sqlite_connection_path(fd, path, "INTEL")
        db = sql._connect_verified_sqlite(
            anchored.as_uri() + "?mode=rw&cache=private",
            path,
            fd,
            parent,
            "INTEL",
            timeout=0.25,
            check_same_thread=True,
        )
        sql._validate_connection_path(db, path, "INTEL", anchor=anchor)
        check()
        db.execute("PRAGMA foreign_keys=ON")
        if created:
            _initialize(db)
        validate_schema(db)
        db.execute("PRAGMA synchronous=FULL")
        pages = CAP // db.execute("PRAGMA page_size").fetchone()[0]
        if db.execute(f"PRAGMA max_page_count={pages}").fetchone()[0] != pages:
            raise ValueError("Intel page limit unavailable")
        sql._enable_wal_journal(db, timeout=0.25)
        db.execute("PRAGMA wal_autocheckpoint=128")
        db.execute("PRAGMA journal_size_limit=1048576")
        db.execute("BEGIN IMMEDIATE")
        validate_schema(db)
        yield db
        check()
        db.commit()
        check()
    finally:
        try:
            if db is not None:
                db.close()
        finally:
            if fd is not None:
                os.close(fd)
            os.close(parent)


def stamp(n):
    return datetime.fromtimestamp(n, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class _Reader(sql.DashboardStore):
    """Same descriptor admission, read-only authorizer and budget as the HUD."""

    _validate_current_schema = staticmethod(validate_schema)
    _AUTHORIZED_READS: ClassVar[dict] = {
        "coverage": frozenset(("singleton", "start", "end", "expires", "gaps", "row_count", "revision")),
        "entities": frozenset(("id", "kind", "label")),
        "sightings": frozenset(("entity", "source", "hour", "evidence_ref", "id")),
        "enrichments": frozenset(
            ("entity", "origin", "source", "version", "confidence", "fact", "review_state", "id")
        ),
    }

    def page(self, now, *, limit, after, revision):
        with self._bounded_read():
            # One statement supplies the stamp and the rows, even across a concurrent rebuild.
            rows = self._connection.execute(
                """
                SELECT c.start, c.end, c.expires, c.gaps, c.row_count, c.revision, e.id, e.kind, e.label,
                   s.source, s.hour, s.evidence_ref, f.source, f.version, f.fact, f.confidence, f.origin
                FROM coverage c LEFT JOIN entities e ON e.id>?
                LEFT JOIN sightings s ON s.id=(
                    SELECT s2.id FROM sightings s2 WHERE s2.entity=e.id ORDER BY s2.hour DESC,
                    s2.source,s2.evidence_ref LIMIT 1)
                LEFT JOIN enrichments f ON f.id=(
                    SELECT f2.id FROM enrichments f2 WHERE f2.entity=e.id
                    AND f2.origin IN ('rule','reference') AND f2.review_state='accepted'
                    ORDER BY f2.source,f2.fact LIMIT 1)
                WHERE c.singleton=1 ORDER BY e.id LIMIT ?""",
                (after, limit + 1),
            ).fetchall()
            if not rows:
                raise ValueError("Index not initialized")
            start, end, expires, raw_gaps, total, current = tuple(rows[0])[:6]
            if not re.fullmatch("[a-f0-9]{32}", current) or (revision and revision != current):
                raise ValueError("Snapshot changed")
            if (
                not all(type(v) is int for v in (start, end, expires, total))
                or not 0 <= start < end <= now < expires <= end + 86400
                or end - start > HOURS * 3600
                or not 0 <= total <= 100000
            ):
                raise ValueError("Snapshot unavailable or expired")
            gaps = json.loads(raw_gaps)
            if type(gaps) is not list or len(gaps) > len(GAPS) or not set(gaps) <= GAPS:
                raise ValueError("Coverage unavailable")
            values = []
            for row in rows[:limit]:
                identity, kind, label, source, hour, ref, provider, version, fact, confidence, origin = (
                    tuple(row)[6:]
                )
                if identity is None:
                    continue
                if (
                    type(identity) is not int
                    or not after < identity <= 100000
                    or kind not in KINDS
                    or type(hour) is not int
                    or not start // 3600 <= hour <= end // 3600
                ):
                    raise ValueError("Invalid index")
                for item in (
                    label,
                    source,
                    ref,
                    *(() if origin is None else (provider, version, fact, confidence)),
                ):
                    if type(item) is not str or not 1 <= len(item) <= 253 or not item.isprintable():
                        raise ValueError("Invalid projection")
                values.append(
                    dict(
                        id=identity,
                        kind=kind,
                        label=label,
                        source=source,
                        producer=SESSION_LABEL if source == "zeek-session" else None,
                        hour=stamp(hour * 3600),
                        evidence_ref=ref,
                        context=None
                        if origin is None
                        else dict(
                            source=provider,
                            origin=origin,
                            version=version,
                            fact=fact,
                            confidence=confidence,
                        ),
                    )
                )
            return dict(
                schema="megalodon-intel-index-v1",
                start=stamp(start),
                end=stamp(end),
                expires=stamp(expires),
                gaps=gaps,
                entities=total,
                rows=values,
                next_cursor=f"{current}:{values[-1]['id']}" if len(rows) > limit else None,
                model="waiting for owner binding" if binding_failure() else "disabled",
                provider_request_performed=False,
                limits="Closed sources only. Latest sighting and first deterministic context per entity. "
                "Relationships describe indexed records, not exposure or malicious intent.",
            )


def query(home=None, *, now=None, limit=25, cursor=None):
    require_local()
    revision, after = None, 0
    if cursor is not None:
        if type(cursor) is not str or not re.fullmatch("[a-f0-9]{32}:[1-9][0-9]{0,5}", cursor):
            raise ValueError("Invalid page")
        revision, value = cursor.split(":")
        after = int(value)
    if (
        type(limit) is not int
        or not 1 <= limit <= 100
        or type(after) is not int
        or not 0 <= after <= 100000
    ):
        raise ValueError("Invalid page")
    with _Reader(path_for(home)) as reader:
        return reader.page(
            int(datetime.now(timezone.utc).timestamp()) if now is None else now,
            limit=limit,
            after=after,
            revision=revision,
        )
