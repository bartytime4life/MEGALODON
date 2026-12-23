"""Check Linux installation prerequisites or test an installed MEGALODON wheel. Use Python -IB without sudo."""
from __future__ import annotations

import argparse
from base64 import urlsafe_b64encode
from contextlib import closing, contextmanager
from dataclasses import replace
from datetime import datetime, timezone
from hashlib import sha256
from html import escape
from importlib import import_module, metadata, util
import json
import os
from pathlib import Path
import re
import stat
import sys
from time import monotonic
from typing import NamedTuple


class CheckError(ValueError):
    pass


def require(ok):
    if not ok:
        raise CheckError


def count(value):
    require(type(value) is int and 0 <= value < 2**63)
    return value


def installed_package():
    """Verify package members against local wheel RECORD before application imports."""
    dist = metadata.distribution("megalodon-defense")
    root = Path(dist.locate_file("megalodon")).resolve(strict=True)
    spec = util.find_spec("megalodon")
    require(sys.prefix != sys.base_prefix and root.is_relative_to(Path(sys.prefix).resolve()))
    require(spec and spec.origin and Path(spec.origin).resolve() == root / "__init__.py")
    require(re.fullmatch(r"[0-9A-Za-z][0-9A-Za-z.+_-]{0,63}", dist.version))
    expected = {}
    for item in dist.files or ():
        if item.parts[0] != "megalodon" or "__pycache__" in item.parts:
            continue
        require(".." not in item.parts and item.hash and item.hash.mode == "sha256")
        rel = item.relative_to("megalodon").as_posix()
        require(rel not in expected)
        expected[rel] = item.hash.value
    digest = sha256()
    total = 0
    for path in sorted(root.rglob("*")):
        require(not path.is_symlink())
        if "__pycache__" in path.parts or path.is_dir():
            continue
        name = path.relative_to(root).as_posix()
        require(path.is_file() and name in expected)
        size = path.stat().st_size
        total += size
        require(size <= 8 * 1024**2 and total <= 32 * 1024**2)
        with path.open("rb") as stream:
            raw = stream.read(size + 1)
        require(len(raw) == size)
        hashed = sha256(raw).digest()
        require(urlsafe_b64encode(hashed).decode().rstrip("=") == expected.pop(name))
        digest.update(name.encode() + b"\0" + hashed)
    require(not expected and total > 0)
    return dist.version, digest.hexdigest()


def replay():
    from megalodon.reference import evaluate_corpus

    result = evaluate_corpus()
    scenarios = result["scenarios"]
    require(result["schema"] == "synthetic-corpus-evaluation-v1" and result["all_match"] is True)
    require(result["network_access_performed"] is False and result["action_status"] == "not_attempted"
            and result["persistence_status"] == "not_attempted")
    require(0 < len(scenarios) == count(result["evaluated_scenarios"]))
    total = 0
    for case in scenarios:
        require(case["matches_expected"] is True and case["expected"] == case["observed"]
                and case["action_status"] == "not_attempted" and case["quality_label"] == "synthetic-only")
        total += count(case["records"])
    require(total == count(result["validated_total_records"]) and total > 0)
    return f"{len(scenarios)} scenarios matched across {total:,} synthetic records."


def fixture_drill():
    from megalodon import drill

    result = drill.run(fixtures_only=True)
    require(result["schema"] == "megalodon-drill-v1" and result["profile"] == "fixtures_only")
    expected = {"network", "canary", "persistence", "binaries"}
    excluded = {"ransomware", "listeners", "ancestry", "alerts"}
    checks = result["checks"]
    require(len(checks) == len(expected | excluded))
    require({item["name"] for item in checks} == expected | excluded)
    for item in checks:
        if item["name"] in expected:
            require(item["status"] == "passed" and item["expected"] and not item["missing"]
                    and set(item["expected"]) <= set(item["observed"]))
        else:
            require(item["status"] == "skipped")
    require(count(result["passed"]) == count(result["skipped"]) == 4 and count(result["failed"]) == 0)
    return "Network, canary, persistence and program integrity passed. Four live or delivery checks excluded."


def binding():
    from megalodon import ai_provider, local_model_runtime
    from megalodon.config import AISettings

    reason = "OWNER_MODEL_BINDING_NOT_RECORDED"
    require(local_model_runtime.binding_failure() == reason)
    state = ai_provider.status(AISettings(enabled=True), probe=False)
    require(state["binding_status"] == "UNBOUND" and state["error_code"] == reason
            and state["inference_verified"] is False)
    return "UNBOUND. General analysis is on hold. No operational inference was requested."


class PathBlocked(CheckError):
    """The environment could not establish trusted ownership of the directory chain."""


def check_ancestry(directory):
    from megalodon import local_install

    try:
        local_install._validate_directory_chain(directory)
    except local_install.InstallError:
        raise PathBlocked from None


def desktop_identity(digest, version):
    from megalodon import execution_boundary, local_install as install

    execution_boundary.require_effects_allowed()
    paths = install.install_paths()
    rc, info = install.status(paths)
    require(rc == 0 and info["status"] == "ready" and info["version"] == version)
    release = install._expected_release(paths, info["selected_release"])
    require(install._current_target(paths) == release
            and Path(sys.prefix).resolve() == (release / "venv").resolve(strict=True))
    check_ancestry(release)
    receipt = json.loads(install._regular_owned_file(release / "release.json", maximum=16384),
                         object_pairs_hook=install._pairs)
    require(receipt["schema"] == "megalodon-release-v1" and receipt["package_sha256"] == digest)
    return paths


def hud(paths, digest):
    from megalodon.install_lifecycle import verify_running

    verify_running(paths, digest, timeout=3)
    return "Managed user service owns the loopback HUD and reports this package digest."


class AuditIssue(CheckError):
    """Only fixed diagnostic text can enter the tester report."""


class AuditMissing(AuditIssue):
    pass


@contextmanager
def _private_file(path, *, readable=False):
    """Use the installed reader's ownership, ancestry and no-follow rules. Never create."""
    from megalodon import storage

    directory = storage._open_private_directory(path.parent, create=False, prefix="EVIDENCE")
    try:
        fd, _ = storage._open_private_database(path, directory, writable=False, create=False,
                                               identity_only=not readable, prefix="EVIDENCE")
        try:
            yield directory, fd
        finally:
            os.close(fd)
    finally:
        os.close(directory)


def _catalog(root, default):
    return _catalog_snapshot(root, default)[0]


def _catalog_snapshot(root, default):
    """Read segment metadata and policy together without acquiring a writer lease."""
    from megalodon import evidence_storage as evidence, local_install, storage

    try:
        with _private_file(root / "catalog.json", readable=True) as (_, fd):
            limit = evidence.MAX_CATALOG_BYTES
            require(os.fstat(fd).st_size <= limit)
            with os.fdopen(fd, "rb", closefd=False) as stream:
                raw = stream.read(limit + 1)
            require(len(raw) <= limit)
    except storage.StorageSchemaError as exc:
        if str(exc) in ("EVIDENCE:NO_DIRECTORY", "EVIDENCE:NO_DATABASE"):
            return [], None
        raise
    value = json.loads(raw, object_pairs_hook=local_install._pairs)
    require(type(value) is dict and type(value["version"]) is int and value["version"] == 1)
    entries = value["entries"]
    require(type(entries) is list and len(entries) <= evidence.MAX_ENTRIES)
    seen = set()
    for row in entries:
        key = row["id"]
        require(re.fullmatch(r"[a-f0-9]{32}", key) and key not in seen)
        seen.add(key)
        require(row["kind"] in ("core", "generic", "receipt") and row["category"] in evidence.CATEGORIES)
        require(row["state"] in ("open", "closed", "building", "needs_review", "deleting", "deleted"))
        evidence.epoch(row["created_at"])
        count(row["records"])
        for field in ("dev", "ino"):
            require(type(row[field]) is int and 0 <= row[field] < 2**64)
        require(type(row.get("legacy", False)) is bool and type(row["path"]) is str)
        if not row.get("legacy"):
            require(row["path"] == key + ".db")
        if row["kind"] == "core":
            require(row["category"] == "packets")
            if row.get("legacy"):
                require(row["path"] == str(default) and row["state"] == "closed")
    return entries, value.get("policy")


class AuditSelection(NamedTuple):
    selected: tuple | None
    sealed: dict | None
    segments: int
    records: int
    held: int
    gaps: int


def _selection(root, default):
    """Mirror ManagedDashboardReader's persisted selection without taking the HUD lease."""
    from megalodon import storage

    entries = _catalog(root, default)
    core = [e for e in entries if e["kind"] == "core" and e["state"] in ("open", "closed") and e["records"]]
    selected = max(core, key=lambda e: e["created_at"], default=None)
    sealed = max((e for e in core if e["state"] == "closed"), key=lambda e: e["created_at"], default=None)
    held = [e for e in entries if e["state"] == "needs_review"]
    links = {(e["id"], e.get("source_segment")) for e in entries
             if e["category"] == "packet_rollups" and e["state"] == "closed"}
    gaps = sum(1 for e in entries if e["kind"] == "core" and e.get("compaction_state") == "complete"
               and (e.get("compacted_to"), e["id"]) not in links)
    if selected and selected["state"] == "open":
        info = (root / selected["path"]).lstat()
        storage._validate_private_database_stat(info, writable=False, prefix="EVIDENCE")
        require((info.st_dev, info.st_ino) == (selected["dev"], selected["ino"]))
    # The open segment's record count can legitimately advance during the sample.
    identity = (selected["state"], selected["id"], selected["dev"], selected["ino"]) if selected else None
    return AuditSelection(identity, sealed, len(core), sum(e["records"] for e in core), len(held), gaps)


def _sealed_counts(path, entry):
    """Read one sealed file without taking WAL locks or creating coordination files."""
    import sqlite3
    from megalodon import managed_detections, storage

    with _private_file(path) as (directory, fd):
        before = managed_detections._identity(fd)
        require(before[:2] == (entry["dev"], entry["ino"]))

        def check_file():
            require(storage._path_matches_descriptor(path, fd) and managed_detections._identity(fd) == before)
            sidecars = storage._validate_sqlite_sidecars(path, directory, writable=False, prefix="EVIDENCE")
            require("-journal" not in sidecars)
            if "-wal" in sidecars:
                require(os.stat(path.name + "-wal", dir_fd=directory, follow_symlinks=False).st_size == 0)

        check_file()
        anchor = storage._anchored_database_path(fd, path, "EVIDENCE")
        uri = anchor.as_uri() + "?mode=ro&immutable=1&cache=private"
        with closing(sqlite3.connect(uri, uri=True, timeout=0)) as db:
            storage._validate_connection_path(db, path, "EVIDENCE", anchor=anchor)
            deadline = monotonic() + managed_detections.QUERY_SECONDS
            db.set_progress_handler(lambda: int(monotonic() > deadline), 1000)
            storage.DashboardStore._enable_query_only(db)
            storage.DashboardStore._validate_current_schema(db)
            db.set_authorizer(storage.DashboardStore._authorize)
            events, detections = db.execute(
                "SELECT (SELECT COUNT(*) FROM events), (SELECT COUNT(*) FROM detections)").fetchone()
        check_file()
    if count(events) != entry["records"]:
        raise AuditIssue("Sealed event count differs from the catalog. Preserve the segment for review.")
    return f"Newest sealed segment only. Events {events:,} (catalog count matched) · Detections {count(detections):,}."


def history(paths, add=None):
    from megalodon import managed_detections
    from megalodon.config import load_settings

    path = paths.data / "megalodon.db"
    if Path(load_settings(paths.settings).db_path) != path:
        raise AuditIssue("Configured database differs from the managed default. No alternate file opened.")
    root = managed_detections.folder()
    try:
        plan = _selection(root, path)
    except Exception:
        raise AuditIssue("Managed catalog or selected file could not be validated. Check storage and permissions.") from None
    if add and (plan.selected or plan.held or plan.gaps):
        source = plan.selected[0] if plan.selected else "configured default"
        add("Managed history", "BLOCKED" if plan.held or plan.gaps else "PASS",
            f"Catalog selection is {source}. Eligible segments {plan.segments:,} · Catalog records {plan.records:,} · "
            f"Protected segments {plan.held:,} · Missing reciprocal rollup links {plan.gaps:,}. Metadata only.")
    if not plan.selected:
        return _default_history(path)
    sealed = plan.sealed
    if not sealed:
        raise AuditMissing("Only open managed evidence is available. Retry after the HUD seals a segment.")
    try:
        detail = _sealed_counts(path if sealed.get("legacy") else root / sealed["path"], sealed)
        after = _selection(root, path)
        if (after.selected != plan.selected or after.sealed != sealed
                or after.held != plan.held or after.gaps != plan.gaps):
            raise AuditMissing("Managed evidence rotated during the check. Retry when storage is idle.")
    except AuditIssue:
        raise
    except Exception:
        raise AuditIssue("Sealed segment read refused. Check file identity, schema and sidecars. No fallback used.") from None
    return detail


def _default_history(path):
    from megalodon.storage import DashboardStore, StorageSchemaError

    try:
        with DashboardStore(path) as reader:
            summary = reader.summary()
            latest = reader.ingestion_runs(limit=1, source="scapy")
    except StorageSchemaError as exc:
        import sqlite3

        cause = exc.__cause__
        for _ in range(4):
            if cause is None:
                break
            if isinstance(cause, PermissionError):
                raise AuditIssue("Audit file access denied. Check ownership and permissions.") from None
            if isinstance(cause, sqlite3.Error):
                number = getattr(cause, "sqlite_errorcode", 0) & 255
                if number == sqlite3.SQLITE_CORRUPT:
                    raise AuditIssue("SQLite reported corruption. Preserve the database and sidecars for recovery.") from None
                if number == sqlite3.SQLITE_NOTADB:
                    raise AuditIssue("SQLite could not recognize the database format. Preserve the original file.") from None
                if number in {sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED}:
                    raise AuditIssue("Audit database busy. Retry when storage is idle.") from None
            cause = cause.__cause__
        code = str(exc).removeprefix("DASHBOARD_STORE:")
        if code == "NO_DATABASE":
            raise AuditMissing("No audit database at the configured location. Check first-run status or missing history.") from None
        if code == "NO_DIRECTORY":
            raise AuditMissing("Audit directory missing. Check the managed data location.") from None
        if code in {"UNSAFE_DIRECTORY", "UNSAFE_ANCESTOR", "UNSAFE_DATABASE", "SYMLINK_REFUSED", "UNSAFE_SIDECAR", "UNSAFE_SIDECAR_STATE"}:
            raise AuditIssue("Audit path refused. Check ownership, permissions, links and SQLite sidecars.") from None
        if code in {"READ_BUSY", "DIRECTORY_CHANGED", "READ_BUDGET_EXCEEDED"}:
            raise AuditIssue("Audit read busy or interrupted. Retry when storage is idle.") from None
        if code == "INCOMPATIBLE_SCHEMA":
            raise AuditIssue("Audit schema validation failed. Preserve the database for compatibility review.") from None
        if code == "UNSUPPORTED_SQLITE":
            raise AuditIssue("SQLite runtime does not support this read-only audit reader.") from None
        raise AuditIssue("Audit open or read failed. Preserve the database and check storage access.") from None
    events = count(summary["events"])
    findings = count(summary["detections"])
    detail = f"{events:,} events and {findings:,} detections across all sources."
    if not latest:
        return detail + " No Scapy run recorded. Live collection unverified."
    row = latest[0]
    state = row["status"]
    require(row["source"] == "scapy" and state in (
        "completed", "failed", "running", "incomplete", "reconciliation_required"))
    started = datetime.fromisoformat(row["started_at"])
    require(started.utcoffset() is not None)
    stamp = started.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    return detail + f" Latest Scapy record ({stamp}) was {state}, {count(row['processed_count']):,} processed. Historical only."


def saved_ollama(paths):
    """Read only the private v2 selection saved by Setup. No fallback to defaults."""
    from megalodon import ai_provider, local_install as install
    from megalodon.config import load_settings

    settings = load_settings(paths.settings).ai
    require(settings.provider == "ollama" and settings.endpoint == "http://127.0.0.1:11434")
    profile = Path.home() / ".config" / "megalodon" / "qwen-profile.json"
    check_ancestry(profile.parent)
    require(profile.lstat().st_mode & 0o077 == 0)
    raw = install._regular_owned_file(profile, maximum=1024)
    data = json.loads(raw, object_pairs_hook=install._pairs)
    require(type(data) is dict and set(data) == {
        "schema", "model", "model_digest", "compute_mode", "timeout_seconds"})
    require(data.pop("schema") == "megalodon-local-model-v2")
    selected = replace(settings, enabled=True, keep_warm=False, **data)
    ai_provider._validate_settings(selected)
    return selected


class ReplyFailure(CheckError):
    """Only the provider's fixed, reviewed failure code may reach a report."""


def ready(paths, selected, digest, version):
    from megalodon import execution_boundary
    from megalodon.model_test import ModelTest

    execution_boundary.require_effects_allowed()
    require(desktop_identity(digest, version) == paths and saved_ollama(paths) == selected)
    hud(paths, digest)
    probe = ModelTest(lambda: selected)
    probe.prepare()
    try:
        probe.run()
    except ValueError:
        from megalodon.model_test import MESSAGES
        code = probe.snapshot().get("error_code")
        if code in MESSAGES:
            raise ReplyFailure(code) from None
        raise
    state = probe.snapshot()
    require(state["state"] == "passed" and state["error_code"] is None)
    require(desktop_identity(digest, version) == paths and saved_ollama(paths) == selected)
    hud(paths, digest)
    return f"Saved Ollama model returned READY in {count(state['duration_ms']):,} ms. Quality and general analysis unverified."


def directory_check(target, *, private):
    """Mirror local_install._owned_directory without creating a missing path or importing the checkout."""
    current = Path(target.anchor)
    for index, part in enumerate(target.parts[1:], start=1):
        current /= part
        leaf = current == target
        depth = len(target.parts) - 1 - index
        location = "Directory" if leaf else f"Ancestor ({depth} above target)"
        try:
            info = current.lstat()
        except FileNotFoundError:
            if os.access(current.parent, os.W_OK | os.X_OK):
                return "PASS", "Target absent. Nearest existing parent has write and search access."
            return "BLOCKED", "Existing parent lacks write or search access."
        mode = info.st_mode
        if not stat.S_ISDIR(mode):
            return "BLOCKED", f"{location} is a symlink or non-directory. Review the path."
        if info.st_uid != os.geteuid() and (leaf or info.st_uid != 0):
            return "BLOCKED", f"{location} has an unexpected owner. Review ownership."
        permissions = stat.S_IMODE(mode)
        if permissions & 0o022 and (leaf or not (mode & stat.S_ISVTX)):
            return "BLOCKED", (f"{location} mode {permissions:04o} permits group or other writes. "
                               "Review shared access before changing permissions.")
        if leaf and private and permissions & 0o077:
            return "BLOCKED", f"Private directory mode {permissions:04o} grants group or other access. Use owner-only access."
        if not os.access(current, os.X_OK | (os.W_OK if leaf else 0)):
            return "BLOCKED", f"{location} lacks required access. Check search and target write permissions."
    return "PASS", "Existing directory ownership and permissions checked."


def check_install_directories(add):
    # Keep this standalone for python -IB before the application exists.
    def base(name, default):
        raw = os.environ.get(name, default)
        path = Path(raw)
        if (not raw or len(raw) > 4096 or any(ord(c) < 32 for c in raw)
                or not path.is_absolute() or ".." in path.parts):
            add(name, "BLOCKED", "Use an absolute directory path without controls or parent traversal.")
            return None
        return path

    def check(label, target, *, private=False):
        try:
            state, detail = directory_check(target, private=private)
        except (OSError, ValueError):
            state, detail = "BLOCKED", "Cannot inspect directory metadata. Review path access."
        add(label, state, detail)

    try:
        home = base("HOME", str(Path.home()))
    except (OSError, RuntimeError):
        add("HOME", "BLOCKED", "Cannot determine the home directory.")
        return
    if home is None:
        return
    check("~/.local/bin", home / ".local/bin")
    data = base("XDG_DATA_HOME", str(home / ".local/share"))
    config = base("XDG_CONFIG_HOME", str(home / ".config"))
    if data is not None:
        for suffix in ("megalodon", "megalodon/releases", "megalodon/data"):
            check(f"$XDG_DATA_HOME/{suffix}", data / suffix, private=True)
        for suffix in ("applications", "icons/hicolor/scalable/apps"):
            check(f"$XDG_DATA_HOME/{suffix}", data / suffix)
    if config is not None:
        check("$XDG_CONFIG_HOME/megalodon", config / "megalodon", private=True)


def preflight_checks(add):
    supported = sys.version_info >= (3, 11)
    add("Python version", "PASS" if supported else "BLOCKED", "The Linux installer requires Python 3.11 or newer.")
    for name in ("sqlite3", "tomllib", "venv", "ensurepip"):
        try:
            import_module(name)
        except Exception:
            detail = f"Cannot import {name}. "
            if name in ("venv", "ensurepip"):
                detail += ("On Debian or Ubuntu, install python3-venv for the system Python or "
                           f"python{sys.version_info.major}.{sys.version_info.minor}-venv for a matching packaged Python.")
            else:
                detail += "Select a Python 3.11+ installation with this standard library module."
            add(name, "BLOCKED", detail)
        else:
            add(name, "PASS", "Module imported.")
    check_install_directories(add)


def run(*, fixtures=False, desktop=False, test_ollama=False, expect_package=None, preflight=False):
    if preflight and (fixtures or desktop or test_ollama or expect_package is not None):
        raise ValueError("Run installed checks separately from --preflight.")
    checks = []
    report = dict(schema="megalodon-tester-v1", started_utc=datetime.now(timezone.utc).isoformat(timespec="seconds"),
                  python=sys.version.split()[0], checks=checks, acceptance_authority=False)

    def add(label, state, detail):
        checks.append(dict(check=label, state=state, detail=detail))

    def attempt(label, fn, problem, success="Verified"):
        try:
            value = fn()
            require(bool(value))
        except PathBlocked:
            add(label, "BLOCKED", "Directory trust check refused the path. Retry from a normal desktop terminal. "
                "Verify ownership before considering any repair.")
            return None
        except AuditIssue as exc:
            add(label, "BLOCKED" if isinstance(exc, AuditMissing) else "FAIL", str(exc))
            return None
        except ReplyFailure as exc:
            add(label, "FAIL", f"{exc}. {problem}")
            return None
        except Exception:
            # Never print file paths, provider replies, exceptions or operator settings.
            add(label, "FAIL", problem)
            return None
        add(label, "PASS", value if type(value) is str else success)
        return value

    start = monotonic()
    if preflight:
        report["scope"] = "installer-prerequisites"
        preflight_checks(add)
        return finish(report, start)

    identity = attempt("Installed wheel", installed_package,
                       "Use the installed virtual environment. Before installing, run with --preflight instead.",
                       "Package files match the local wheel record.")
    paths = selected = hold = None
    intact = False
    if identity:
        version, digest = identity
        report.update(version=version, package_sha256=digest)
        intact = expect_package is None or expect_package == digest
        if expect_package is None:
            add("Build comparison", "SKIP", "No independent package digest supplied. Local wheel records only.")
        elif intact:
            add("Build comparison", "PASS", "Package bytes match the supplied SHA-256.")
        else:
            add("Build comparison", "FAIL", "Package differs from the supplied SHA-256. Further checks stopped.")
    if intact:
        attempt("Detector replay", replay, "Packaged data or detector results did not verify. Review the installed build.")
        if fixtures:
            attempt("Temporary fixtures", fixture_drill, "Fixture drill incomplete. Review megalodon drill --fixtures-only.")
        hold = attempt("AI release policy", binding, "Expected UNBOUND policy could not be confirmed. Stop for review.")
        if desktop:
            paths = attempt("Managed installation", lambda: desktop_identity(digest, version),
                            "Check megalodon-manage status and the selected release. No repair attempted.",
                            "Selected release, settings, launchers and install digest agree.")
            if paths:
                attempt("Running HUD", lambda: hud(paths, digest),
                        "Managed HUD identity unconfirmed. Check the user service and relaunch the selected build.")
                attempt("Audit read", lambda: history(paths, add),
                        "Audit settings or returned records could not be validated.")
                selected = attempt("Saved Ollama profile", lambda: saved_ollama(paths),
                                   "No valid private Ollama v2 selection. Save the local model in Setup or check runtime type.",
                                   "Saved selection validated. Availability requires a response test.")
    if not intact and fixtures:
        add("Temporary fixtures", "BLOCKED", "Verify the package before fixture checks.")
    elif not fixtures:
        add("Temporary fixtures", "SKIP", "Use --fixtures to exercise four controlled checks on temporary files and data.")
    if not desktop:
        add("Desktop checks", "SKIP", "Use --desktop with the active managed release after build verification.")
    elif not intact:
        add("Desktop checks", "BLOCKED", "Verify the package before desktop checks.")
    # Include nested verdicts: a readable segment can still have a blocked catalog.
    blockers = [c["check"] for c in checks if c["state"] not in ("PASS", "SKIP")]
    if not test_ollama:
        add("Ollama response", "SKIP", "No model contacted. Use --desktop --test-ollama to request READY.")
    elif blockers or not (paths and selected and hold):
        reason = ", ".join(blockers) or "desktop selection or release policy"
        add("Ollama response", "BLOCKED", f"No model contacted. Resolve these checks first: {reason}.")
    else:
        attempt("Ollama response", lambda: ready(paths, selected, digest, version),
                "READY unconfirmed. Check the managed HUD, saved selection and local service.")
    return finish(report, start)


def finish(report, start):
    report["elapsed_ms"] = round((monotonic() - start) * 1000)
    report["result"] = "REVIEW" if any(c["state"] in ("FAIL", "BLOCKED") for c in report["checks"]) else "CHECKS_PASSED"
    return report


LIMIT = ("Checks cover this run only. Replay uses synthetic data. Audit counts do not prove active capture. "
         "No claim of model quality, live protection or release approval.")
PREFLIGHT_LIMIT = "Read-only preflight. The installer rechecks permissions. Package installation and model access were not tested."


def text_report(report):
    preflight = report.get("scope") == "installer-prerequisites"
    lines = [f"MEGALODON  /  {report['result']}  /  {report['started_utc']}"]
    if preflight:
        lines.append(f"Python {report['python']}   Installer prerequisites   {report['elapsed_ms']} ms")
    else:
        lines.extend([f"Python {report['python']}   Package {report.get('version', 'unverified')}   {report['elapsed_ms']} ms",
                      f"Package SHA-256  {report.get('package_sha256', 'unavailable')}"])
    for row in report["checks"]:
        lines.append(f"{row['state']:7} {row['check']}  {row['detail']}")
    return "\n".join([*lines, PREFLIGHT_LIMIT if preflight else LIMIT])


def html_report(report):
    rows = "".join(
        f'<article><strong class="{escape(row["state"])}">{escape(row["state"])}</strong>'
        f'<div><h2>{escape(row["check"])}</h2><p>{escape(row["detail"])}</p></div></article>'
        for row in report["checks"])
    title = "Review needed" if report["result"] == "REVIEW" else "Requested checks passed"
    preflight = report.get("scope") == "installer-prerequisites"
    identity = ("Installer prerequisites" if preflight else
                f"Package {escape(report.get('version','unverified'))} · SHA-256<br>\n"
                f"<code>{escape(report.get('package_sha256','unavailable'))}</code>")
    return """<!doctype html><html lang="en"><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>MEGALODON · Test report</title>
<style>
body{font:16px/1.5 system-ui;background:#081722;color:#eff8fc;margin:auto;max-width:780px;padding:4vw}
header,footer{color:#b9d2e1}header{border-top:4px solid #56ddcd;padding-top:20px}
h1{line-height:1.1;color:#fff;margin:12px 0}h2{font-size:1rem;margin:0}
p{margin:4px 0;color:#bdd1de}article{display:grid;grid-template-columns:6em auto;
border-top:1px solid #335166;padding:14px 0}main{margin:24px 0}
strong,b{letter-spacing:.04em;font-size:.86rem;color:#6fe5cf}
.FAIL,.BLOCKED{color:#ffb591}.SKIP{color:#c8ced8}code{overflow-wrap:anywhere}
@media(max-width:420px){article{display:block}}@media print{*{color:#111!important;background:white!important}
article{break-inside:avoid}}</style>""" + f"""
<header><b>MEGALODON &nbsp; / &nbsp; LOCAL TEST REPORT</b><h1>{title}</h1>
{escape(report['started_utc'])} · Python {escape(report['python'])} · {report['elapsed_ms']} ms
<p>{identity}</p></header>
<main>{rows}</main><footer>{PREFLIGHT_LIMIT if preflight else LIMIT}</footer></html>"""


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--preflight", action="store_true",
                        help="Check Python and Linux installation directory permissions without changing files.")
    parser.add_argument("--expect-package", metavar="SHA256", help="Compare against a reviewed package digest.")
    parser.add_argument("--fixtures", action="store_true", help="Use temporary synthetic drill files.")
    parser.add_argument("--desktop", action="store_true",
                        help="Check managed install, local HUD health, audit counts and saved Ollama selection.")
    parser.add_argument("--test-ollama", action="store_true",
                        help="Request one fixed READY test after prerequisite checks pass. May load the saved local model.")
    parser.add_argument("--format", choices=("text", "json", "html"), default="text")
    args = parser.parse_args(argv)
    if not sys.flags.isolated or not sys.dont_write_bytecode:
        parser.error("Run with python -IB. Use the target Python for --preflight or the installed environment for tests.")
    if sys.platform != "linux" or os.geteuid() == 0:
        parser.error("Use a regular Linux account without sudo.")
    if args.preflight and (args.fixtures or args.desktop or args.test_ollama or args.expect_package is not None):
        parser.error("--preflight checks prerequisites only. Run installed checks separately.")
    if args.test_ollama and not args.desktop:
        parser.error("--test-ollama needs --desktop and a saved local Ollama selection.")
    if args.expect_package is not None and not re.fullmatch(r"[0-9a-f]{64}", args.expect_package):
        parser.error("Expected 64 lowercase SHA-256 digits.")
    report = run(preflight=args.preflight, fixtures=args.fixtures, desktop=args.desktop, test_ollama=args.test_ollama,
                 expect_package=args.expect_package)
    if args.format == "json":
        print(json.dumps(report, sort_keys=True, indent=2))
    else:
        print(html_report(report) if args.format == "html" else text_report(report))
    return 0 if report["result"] == "CHECKS_PASSED" else 1


if __name__ == "__main__":
    raise SystemExit(main())
