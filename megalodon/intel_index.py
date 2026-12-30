"""Offline projection of sealed evidence. Never start a service or collect packets."""

from __future__ import annotations

from collections import defaultdict
from contextlib import closing
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import time

from . import managed_detections as managed, sqlite_recovery_workflow as recovery, storage
from .evidence_storage import epoch
from .intel_store import HOURS, MAX_ROWS, path_for, require_local, writer
from .zeek_versions import SESSION_PRODUCERS
from .packet_qualification import QUALIFIED_RUN_SQL
from .security_patterns import REFERENCE_LINKS
from .validation import parse_ip, parse_dns_name, parse_ja3, parse_ja4

_PACKET = (
    """SELECT e.id,e.observed_at,e.src_ip,e.dst_ip,e.protocol,e.dst_port,r.status,
             d.rule_id,d.evidence_json,d.id FROM events e
             JOIN ingestion_run_events l ON l.event_id=e.id JOIN ingestion_runs r ON l.run_id=r.id
             LEFT JOIN detections d ON d.event_id=e.id
             WHERE """
    + QUALIFIED_RUN_SQL
    + " ORDER BY e.id DESC,d.id LIMIT ?"
)
_GENERIC = "SELECT id,observed_at,source,data FROM records ORDER BY id DESC LIMIT ?"
_CATEGORIES = {"packets", "flows", "findings", "resources", "network", "sensor_logs"}
_PRIVATE = (
    OSError,
    ValueError,
    TypeError,
    KeyError,
    sqlite3.Error,
    OverflowError,
    RecursionError,
    AttributeError,
    IndexError,
    recovery._RecoveryFailure,
    managed.ManagedError,
)
_PACKAGE = re.compile("[a-z0-9][a-z0-9.+-]{0,95}")
_CVE = re.compile("CVE-[0-9]{4}-[0-9]{4,8}")
_LIMIT_SECONDS = 15


def _require(value):
    if not value:
        raise ValueError("Unsupported metadata")


def _pairs(items):
    result = {}
    for key, value in items:
        _require(key not in result)
        result[key] = value
    return result


def _json(raw):
    return json.loads(raw, object_pairs_hook=_pairs, parse_constant=lambda _: _require(False))


def _ip(raw):
    _require(type(raw) is str and 1 <= len(raw) <= 45 and raw == raw.strip())
    return parse_ip(raw)


def _network(data):
    src, dst = _ip(data["src_ip"]), _ip(data["dst_ip"])
    port, protocol = data.get("dst_port"), data["protocol"]
    result = [("ip", src), ("ip", dst)]
    if port is not None and protocol in ("TCP", "UDP", "SCTP", "DCCP"):
        _require(type(port) is int and 0 <= port <= 65535)
        result.append(("service", f"{protocol.lower()}/{port}"))
    return result


def _project(entry, row, gaps, session_connections=None):
    identifier = row[0]
    _require(type(identifier) is int and 1 <= identifier < 2**63)
    ref = entry["id"] + ":" + str(identifier)
    category = entry["category"]
    if category == "packets":
        _, _, src, dst, proto, port, status, rule, raw, _detection = row
        if status != "completed":
            gaps.add("incomplete_receipt")
        out = _network(dict(src_ip=src, dst_ip=dst, protocol=proto, dst_port=port))
        if rule in REFERENCE_LINKS:
            out.append(("rule", rule))
            info = _json(raw)
            _require(type(info) is dict)
            for name in {
                "IOC_MATCH": ("matched_domain", "server_name"),
                "DGA_DOMAIN": ("domain",),
                "DNS_TUNNEL_CHURN": ("registrable_domain",),
            }.get(rule, ()):
                if name in info:
                    out.append(("domain", parse_dns_name(info[name])))
            for name, fn in (("ja3", parse_ja3), ("ja4", parse_ja4)):
                if rule == "TLS_WITHOUT_SNI" and name in info:
                    out.append(("tls_fingerprint", fn(info[name])))
        return ref, "packets", out
    source, raw = row[2:]
    data = _json(raw)
    _require(type(data) is dict)
    if category == "flows" and source in ("zeek-conn", "zeek-sample", "suricata-eve"):
        if source.startswith("zeek"):
            gaps.add("unqualified_zeek")
        out = _network(data)
    elif category == "findings" and source == "suricata-eve":
        source = "suricata-alert"
        out = _network(data)
    elif category == "network" and source == "network-device-observation":
        node = data["node"]
        _require(type(node) is dict)
        address = _ip(node["ip"])
        out = [("device", address), ("ip", address)]
    elif category == "resources" and source == "local host counters":
        from .host_telemetry import APPS

        apps = data["apps"]
        _require(type(apps) is list and len(apps) <= len(APPS))
        out = [
            ("process", a["id"])
            for a in apps
            if a["id"] in APPS and type(a["process_count"]) is int and 0 < a["process_count"] < 10**8
        ]
    elif category == "sensor_logs" and source == "zeek-session":
        gaps.add("unqualified_zeek")
        fields = data["fields"]
        _require(
            type(fields) is dict
            and data.get("producer") in SESSION_PRODUCERS
            and re.fullmatch("[a-f0-9]{32}", data.get("session", ""))
        )
        if data["kind"] == "conn":
            # Session summaries are stored only as sensor logs. Keep sightings
            # and weights separate even when primary flows cover the same traffic.
            uid = fields.get("source_id")
            _require(
                fields.get("completed") is False
                and type(uid) is str
                and re.fullmatch("[A-Za-z0-9]{1,64}", uid)
                and fields.get("protocol") in ("TCP", "UDP", "ICMP", "ICMPV6", "OTHER")
            )
            out = _network(fields)
            if session_connections is not None:
                key = data["session"], uid
                if key in session_connections:
                    gaps.add("duplicate_session_record")
                    return ref, source, []
                session_connections.add(key)
        elif data["kind"] == "known_services":
            protocol, port = fields["port_proto"], fields["port_num"]
            _require(protocol in ("udp", "tcp") and type(port) is int and 0 <= port <= 65535)
            out = [("ip", _ip(fields["host"])), ("service", f"{protocol}/{port}")]
        else:
            return ref, source, []
    else:
        raise ValueError("Unsupported record")
    return ref, source, out


def _sealed(root, entry, maximum, deadline):
    with closing(recovery._open_source_database(root / entry["path"], immutable=True)) as source:
        before = recovery._file_generation(source.descriptor)
        _require(before[:2] == (entry["dev"], entry["ino"]))
        db = source.connection
        db.execute("PRAGMA trusted_schema=OFF")
        db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 65536)
        db.set_progress_handler(lambda: int(time.monotonic() > deadline), 1000)
        if entry["category"] == "packets":
            storage.DashboardStore._validate_current_schema(db)
            rows = db.execute(_PACKET, (maximum + 1,)).fetchall()
        else:
            _require(
                db.execute("SELECT type FROM sqlite_schema WHERE name='records'").fetchone()[0] == "table"
            )
            rows = db.execute(_GENERIC, (maximum + 1,)).fetchall()
        recovery._assert_database_identity(source, source=True)
        _require(before == recovery._file_generation(source.descriptor))
        return rows


def _observations(home, start, now, gaps):
    root = managed.folder(home)
    try:
        directory = storage._open_private_directory(root, create=False, prefix="INTEL")
        try:
            entries = managed._catalog(directory, root)
        finally:
            os.close(directory)
    except _PRIVATE:
        gaps.add("unavailable_catalog")
        return
    present = set()
    chosen = []
    for entry in entries:
        if (
            type(entry) is not dict
            or type(entry.get("category")) is not str
            or entry["category"] not in _CATEGORIES
            or entry.get("legacy")
        ):
            continue
        if entry.get("state") != "closed":
            if entry.get("state") == "needs_review":
                gaps.add("unreadable_segment")
            continue
        try:
            key = entry["id"]
            _require(
                type(key) is str
                and re.fullmatch("[a-f0-9]{32}", key)
                and entry["path"] == key + ".db"
                and key not in present
                and all(type(entry[k]) is int for k in ("dev", "ino"))
            )
            present.add(key)
            if entry.get("last_at") and epoch(entry["last_at"]) < start:
                continue
            chosen.append((epoch(entry["created_at"]), key, entry))
        except _PRIVATE:
            gaps.add("unreadable_segment")
    if len(chosen) > 64:
        gaps.add("segment_limit")
    deadline = time.monotonic() + _LIMIT_SECONDS
    budget = MAX_ROWS
    session_connections = set()
    for _, _, entry in sorted(chosen, reverse=True)[:64]:
        if not budget or time.monotonic() > deadline:
            gaps.add("row_limit")
            break
        limit = min(budget, 256)
        try:
            rows = _sealed(root, entry, limit, deadline)
        except _PRIVATE:
            gaps.add("unreadable_segment")
            continue
        if len(rows) > limit:
            gaps.add("row_limit")
        for row in rows[:limit]:
            budget -= 1
            try:
                seen = int(epoch(row[1]))
                if seen < start:
                    continue
                _require(seen <= now)
                ref, source, entities = _project(entry, row, gaps, session_connections)
                if entities:
                    yield seen, ref, source, entities
            except _PRIVATE:
                gaps.add("unsupported_record")


def _private_file(path, cap):
    path = storage._absolute_database_path(path, "INTEL")
    directory, descriptor = recovery._open_existing_file(path)
    try:
        before = recovery._file_generation(descriptor)
        _require(0 < os.fstat(descriptor).st_size <= cap)
        with os.fdopen(os.dup(descriptor), "rb") as stream:
            body = stream.read(cap + 1)
        _require(len(body) <= cap and before == recovery._file_generation(descriptor))
        return _json(body)
    finally:
        os.close(descriptor)
        os.close(directory)


def _local_kev(home):
    import hashlib
    from .knowledge import checked_kev_index, MAX_ENTRIES, GENERATION_CAP, SCHEMA

    root = home / ".local/share/megalodon/knowledge"
    state = _private_file(root / "manifest.json", 32768)
    name = state["active"]
    _require(state["schema"] == SCHEMA and re.fullmatch("[a-f0-9]{32}[.]sqlite", name))
    with closing(recovery._open_source_database(root / name, immutable=True)) as source:
        before = recovery._file_generation(source.descriptor)
        _require(os.fstat(source.descriptor).st_size <= GENERATION_CAP)
        with os.fdopen(os.dup(source.descriptor), "rb") as handle:
            _require(hashlib.file_digest(handle, "sha256").hexdigest() == state["digests"][name])
        db = source.connection
        db.execute("PRAGMA trusted_schema=OFF")
        db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 65536)
        deadline = time.monotonic() + 2
        db.set_progress_handler(lambda: int(time.monotonic() > deadline), 1000)
        source_row = db.execute("SELECT data FROM sources WHERE id='kev'").fetchone()
        rows = db.execute(
            "SELECT identifier,edition FROM documents WHERE source='kev' LIMIT ?", (MAX_ENTRIES + 1,)
        ).fetchall()
        _require(before == recovery._file_generation(source.descriptor))
        return checked_kev_index(name, _json(source_row[0]), rows)


def _news(home, start, now):
    from .news import read_items

    items = read_items(home)
    _require(type(items) is list and len(items) <= 100)
    rows = []
    for item in items:
        _require(
            set(item)
            == {"id", "day", "publisher", "url", "title", "cves", "vendors", "products", "techniques"}
        )
        code = item["id"]
        _require(re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,8}|USN-[0-9]{1,8}-[0-9]{1,3}", code))
        when = int(epoch(item["day"] + "T00:00:00Z"))
        if when < start:
            continue
        _require(
            when <= now
            and item["publisher"] in ("CISA", "Ubuntu")
            and 0 < len(item["title"]) <= 200
            and item["title"].isprintable()
            and len(item["url"]) <= 1024
            and item["url"].isprintable()
            and item["url"].startswith(("https://www.cisa.gov/", "https://ubuntu.com/"))
        )
        identifiers = {key: item[key] for key in ("cves", "vendors", "products", "techniques")}
        for values in identifiers.values():
            _require(
                type(values) is list
                and len(values) <= 100
                and all(type(v) is str and 1 <= len(v) <= 128 and v.isprintable() for v in values)
            )
        _require(all(_CVE.fullmatch(v) for v in identifiers["cves"]))
        rows.append((when, item, identifiers))
    return rows


def _packages(path):
    rows = _private_file(path, 1024 * 1024)
    _require(type(rows) is list and 1 <= len(rows) <= 4096)
    versions = {}
    for row in rows:
        _require(
            type(row) is dict
            and set(row) == {"name", "version"}
            and _PACKAGE.fullmatch(row["name"])
            and re.fullmatch("[A-Za-z0-9.+:~_-]{1,96}", row["version"])
            and row["name"] not in versions
        )
        versions[row["name"]] = row["version"]
    return versions


class _Projection:
    def __init__(self, db, now):
        self.db, self.now = db, now
        self.ids = {}
        self.gaps = {"closed_segments_only", "limited_window"}
        self.cves = {}
        self.services = defaultdict(list)

    def entity(self, kind, label):
        key = kind, label
        if key not in self.ids:
            _require(len(self.ids) < 25000)
            self.ids[key] = self.db.execute("INSERT INTO entities(kind,label) VALUES(?,?)", key).lastrowid
        return self.ids[key]

    def link(self, left, right, when, relation):
        if left == right:
            return
        self.db.execute(
            """INSERT INTO relationships VALUES(?,?,?,?,?,1)
            ON CONFLICT(subject,object,relation) DO UPDATE SET weight=weight+1,
            first_seen=min(first_seen,excluded.first_seen),last_seen=max(last_seen,excluded.last_seen)""",
            (left, right, relation, when, when),
        )

    def record(self, seen, ref, source, entities):
        previous = None
        for kind, label in entities:
            identity = self.entity(kind, label)
            added = self.db.execute(
                """INSERT INTO sightings(entity,hour,count,source,evidence_ref)
                VALUES(?,?,1,?,?) ON CONFLICT(entity,source,evidence_ref) DO NOTHING""",
                (identity, seen // 3600, source, ref),
            ).rowcount
            if previous and added and source != "local host counters":
                self.link(
                    previous,
                    identity,
                    seen,
                    "session_record" if source == "zeek-session" else "same_record",
                )
            previous = identity

    def fact(self, identity, fact, source, version, confidence, origin="reference"):
        _require(
            all(
                type(x) is str and 1 <= len(x) <= 253 and x.isprintable()
                for x in (fact, source, version, confidence)
            )
        )
        self.db.execute(
            """INSERT INTO enrichments(entity,fact,origin,source,version,confidence,
                         created_at,review_state) VALUES(?,?,?,?,?,?,?,'accepted')
                         ON CONFLICT(entity,origin,source,fact) DO NOTHING""",
            (identity, fact, origin, source, version, confidence, self.now),
        )

    def references(self, home, locations):
        from .public_suffix import VERSION as PSL_VERSION, registrable_domain
        from .reference.loader import load_iana

        if any(kind == "service" for kind, _ in self.ids):
            iana = load_iana()
            needed = {label for kind, label in self.ids if kind == "service"}
            for row in iana.services:
                key = f"{row.transport}/{row.port_start}"
                if key in needed and row.service_name and row.port_start == row.port_end:
                    self.services[key].append(row.service_name)
        for (kind, label), identity in self.ids.items():
            if kind == "domain":
                base = registrable_domain(label)
                if base:
                    self.fact(identity, base, "Public Suffix List", PSL_VERSION, "grouping")
            if kind == "rule":
                for source, code in REFERENCE_LINKS[label]:
                    if source in ("attack", "d3fend"):
                        self.fact(identity, code, source, "REFERENCE_LINKS-v1", "rule mapping", "rule")
            if kind == "service":
                for name in self.services[label][:8]:
                    self.fact(identity, name, "IANA", iana.services_last_updated, "registration only")
            if kind == "ip" and locations is not None:
                entry = locations.detail(label)
                if entry and re.fullmatch("[A-Z]{2}", entry["country"]):
                    self.fact(
                        identity,
                        entry["country"],
                        "DB-IP City Lite",
                        str(locations.metadata().build_epoch),
                        "approximate country",
                    )
        if locations is None:
            self.gaps.add("locations_unavailable")
        if not self.cves:
            return
        try:
            kev = _local_kev(home)
            if kev["coverage"] != "Supported published records":
                self.gaps.add("kev_subset")
            for cve in set(kev["identifiers"]) & self.cves.keys():
                self.fact(self.cves[cve], "listed", "CISA KEV", kev["edition"], "edition match")
        except _PRIVATE:
            self.gaps.add("kev_unavailable")
        try:
            from . import epss

            scores = epss.lookup(
                list(self.cves),
                folder=home / ".local/share/megalodon/epss",
                now=datetime.fromtimestamp(self.now, timezone.utc),
            )
            edition = scores["edition"]
            if scores["gaps"]:
                self.gaps.add("epss_partial_or_stale")
            for item in scores["scores"]:
                if item["epss"] is not None:
                    self.fact(
                        self.cves[item["cve"]],
                        str(item["epss"]),
                        epss.ATTRIBUTION,
                        edition["model_version"] + " " + edition["score_date"],
                        "population estimate",
                    )
        except _PRIVATE:
            self.gaps.add("epss_unavailable")

    def headlines(self, headlines, packages):
        for when, item, identifiers in headlines:
            code = item["id"]
            news_id = self.entity("news_item", code)
            self.record(when, code, item["publisher"], [("news_item", code)])
            self.db.execute(
                "INSERT INTO news_items VALUES(?,?,?,?,?,?)",
                (
                    news_id,
                    item["title"],
                    item["publisher"],
                    item["day"],
                    item["url"],
                    json.dumps(identifiers),
                ),
            )
            for cve in sorted(set(identifiers["cves"])):
                self.record(when, code, item["publisher"], [("cve", cve)])
                self.cves[cve] = self.entity("cve", cve)
                self.link(news_id, self.cves[cve], when, "names_cve")
            for name in sorted({product.lower() for product in identifiers["products"]} & packages.keys()):
                self.link(news_id, self.ids["package", name], when, "package_name_lead")
            for technique in identifiers["techniques"]:
                if re.fullmatch(r"T[0-9]{4}(?:[.][0-9]{3})?", technique):
                    self.fact(news_id, technique, item["publisher"], item["day"], "headline identifier")


def rebuild(home=None, *, now=None, packages=None, locations=None):
    require_local()
    home = Path.home() if home is None else Path(home)
    end = int(time.time()) if now is None else now
    start = end - HOURS * 3600
    versions = _packages(packages) if packages else {}
    gaps = set()
    observations = list(_observations(home, start, end, gaps))
    try:
        headlines = _news(home, start, end)
    except (ImportError, *_PRIVATE):
        gaps.add("news_unavailable")
        headlines = []
    with writer(path_for(home)) as db:
        if db.execute("SELECT 1 FROM enrichments WHERE origin IN ('owner','model') LIMIT 1").fetchone():
            raise ValueError("Index contains protected review records")
        previous = db.execute("SELECT end,row_count FROM coverage").fetchone()
        if previous and (
            previous[0] > end
            or (
                previous[1]
                and not (versions or headlines or observations)
                and gaps & {"unavailable_catalog", "unreadable_segment"}
            )
        ):
            raise ValueError("Cannot replace the previous index with an unavailable snapshot")
        for table in (
            "coverage",
            "stories",
            "baselines",
            "enrichments",
            "news_items",
            "relationships",
            "sightings",
            "entities",
        ):
            db.execute("DELETE FROM " + table)
        index = _Projection(db, end)
        index.gaps.update(gaps)
        for row in observations:
            index.record(*row)
        if not versions:
            index.gaps.add("inventory_unavailable")
        for pos, (name, version) in enumerate(versions.items(), 1):
            index.record(end, f"inventory:{pos}", "selected inventory", [("package", name)])
            index.fact(
                index.ids["package", name], version, "selected inventory", "v1", "reported version", "rule"
            )
        index.headlines(headlines, versions)
        index.references(home, locations)
        if not index.ids:
            index.gaps.add("no_supported_rows")
        db.execute("""INSERT INTO baselines SELECT entity,source,count(DISTINCT hour),sum(count)
                      FROM sightings GROUP BY entity,source""")
        db.execute("""INSERT INTO stories SELECT source,min(hour),max(hour),count(DISTINCT hour),count(*)
                      FROM (SELECT DISTINCT source,evidence_ref,hour FROM sightings) GROUP BY source""")
        db.execute(
            "INSERT INTO coverage VALUES(1,?,?,?,?,?,?)",
            (
                start,
                end,
                end + 86400,
                json.dumps(sorted(index.gaps)),
                len(index.ids),
                secrets.token_hex(16),
            ),
        )
        return dict(
            schema="megalodon-intel-build-v1",
            entities=len(index.ids),
            gaps=sorted(index.gaps),
            provider_request_performed=False,
        )


def run_cli(args):
    import sys
    from .intel_store import query
    from .offline_locations import OfflineLocations

    try:
        require_local()
        action = args.intel_command
        if action == "index":
            locations = OfflineLocations.open(args.locations) if args.locations else None
            try:
                result = rebuild(packages=args.packages, locations=locations)
            finally:
                if locations is not None:
                    locations.close()
        elif action == "backup":
            result = recovery.backup_database(
                path_for(), args.destination, args.manifest, operation_id=args.operation_id, intel=True
            )
        elif action == "restore":
            result = recovery.restore_database(
                args.source,
                args.manifest,
                args.destination,
                operation_id=args.operation_id,
                intel=True,
                artifact_sha256=args.artifact_sha256,
            )
        elif action in ("query", "export"):
            result = query(limit=100 if action == "export" else 25, cursor=args.cursor)
        else:
            raise ValueError("Unsupported operation")
        print(json.dumps(result, sort_keys=True, allow_nan=False))
        return 2 if result.get("status") == "failed" else 0
    except _PRIVATE:
        print(
            "megalodon: metadata unavailable. Check private inputs, snapshot age and cursor. "
            "Use intel index to rebuild from sealed history.",
            file=sys.stderr,
        )
        return 2
