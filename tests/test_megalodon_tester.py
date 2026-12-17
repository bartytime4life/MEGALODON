"""Isolated tester contracts. Never contact a running model or inspect owner data."""
import importlib.util
import json
import os
from pathlib import Path
import sys
from types import SimpleNamespace

import pytest

from megalodon import ai_provider, config, execution_boundary, local_install, storage
from megalodon import reference
from megalodon.model_test import ModelTest


SPEC = importlib.util.spec_from_file_location(
    "megalodon_tester", Path(__file__).resolve().parents[1] / "tools/megalodon_tester.py")
tester = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(tester)
ORIGINAL_HISTORY = tester.history
DIGEST = "a" * 64


def unexpected(*args, **kwargs):
    pytest.fail("Unexpected desktop, network or provider access")


@pytest.fixture
def isolated(monkeypatch):
    monkeypatch.setattr(tester, "installed_package", lambda: ("0.1.0", DIGEST))
    monkeypatch.setattr(tester, "desktop_identity", unexpected)
    monkeypatch.setattr(tester, "fixture_drill", unexpected)
    monkeypatch.setattr(tester, "saved_ollama", unexpected)
    monkeypatch.setattr(ai_provider, "test_selected_model", unexpected)
    monkeypatch.setattr(ai_provider, "_request", unexpected)
    monkeypatch.setattr(ai_provider, "qwen_provider_posture", unexpected)


def states(report):
    return {item["check"]: item["state"] for item in report["checks"]}


@pytest.mark.parametrize("missing", [None, "ensurepip", "venv", "sqlite3", "tomllib"])
def test_preflight_needs_no_install_or_provider(isolated, monkeypatch, missing):
    monkeypatch.setattr(tester, "installed_package", unexpected)
    monkeypatch.setattr(tester, "check_install_directories", lambda add: None)
    for name in ("ensurepip", "venv", "sqlite3", "tomllib"):
        monkeypatch.setitem(tester.sys.modules, name, None if name == missing else SimpleNamespace())
    report = tester.run(preflight=True)
    assert report["acceptance_authority"] is False and "package_sha256" not in report
    assert report["scope"] == "installer-prerequisites"
    assert all("Read-only preflight" in view and "SHA-256" not in view
               for view in (tester.text_report(report), tester.html_report(report)))
    assert report["result"] == ("REVIEW" if missing else "CHECKS_PASSED")
    assert states(report)["ensurepip"] == ("BLOCKED" if missing == "ensurepip" else "PASS")
    if missing:
        assert states(report)[missing] == "BLOCKED"
    if missing == "ensurepip":
        assert "python3-venv" in tester.text_report(report)
        assert "python3-venv" in tester.html_report(report)


@pytest.fixture
def preflight_home(tmp_path, monkeypatch, installer_fixture_ancestry):
    if sys.platform != "linux" or os.geteuid() == 0:
        pytest.skip("Linux desktop account required")
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.delenv("XDG_DATA_HOME", raising=False)
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    return tmp_path


def directory_results():
    results = {}
    tester.check_install_directories(lambda name, state, detail: results.update({name: (state, detail)}))
    return results


def test_new_install_checks_seven_targets_without_creating_them(preflight_home):
    results = directory_results()
    assert len(results) == 7
    assert all(state == "PASS" and "absent" in detail for state, detail in results.values())
    assert list(preflight_home.iterdir()) == []


def test_sticky_exception_applies_to_parents_only(preflight_home):
    parent = preflight_home / ".local"
    parent.mkdir()
    parent.chmod(0o1777)
    assert directory_results()["~/.local/bin"][0] == "PASS"
    target = parent / "bin"
    target.mkdir()
    target.chmod(0o1777)
    assert directory_results()["~/.local/bin"][0] == "BLOCKED"


def test_owner_only_directory_still_needs_search_access(preflight_home):
    target = preflight_home / ".config/megalodon"
    target.mkdir(parents=True)
    target.chmod(0o600)
    assert directory_results()["$XDG_CONFIG_HOME/megalodon"][0] == "BLOCKED"


def test_group_writable_launcher_is_reported_without_repair(preflight_home, monkeypatch, isolated):
    target = preflight_home / ".local/bin"
    target.mkdir(parents=True)
    target.chmod(0o775)
    monkeypatch.setattr(tester, "installed_package", unexpected)
    report = tester.run(preflight=True)
    assert report["result"] == "REVIEW" and states(report)["~/.local/bin"] == "BLOCKED"
    for view in (tester.text_report(report), tester.html_report(report), json.dumps(report)):
        assert "0775" in view and "~/.local/bin" in view and str(preflight_home) not in view
    assert target.stat().st_mode & 0o777 == 0o775
    assert list(target.iterdir()) == []
    target.chmod(0o755)
    assert directory_results()["~/.local/bin"][0] == "PASS"


@pytest.mark.parametrize("case", ["symlink", "file", "writable", "no-write", "foreign", "error"])
def test_unsafe_launcher_ancestor_blocks_missing_leaf(preflight_home, monkeypatch, case):
    parent = preflight_home / ".local"
    if case == "symlink":
        parent.symlink_to(preflight_home / "missing")
    elif case == "file":
        parent.touch()
    else:
        parent.mkdir()
        if case in ("writable", "no-write"):
            parent.chmod(0o775 if case == "writable" else 0o500)
        else:
            original = Path.lstat

            def observe(path):
                if path != parent:
                    return original(path)
                if case == "error":
                    raise PermissionError("private location")
                return SimpleNamespace(st_mode=original(path).st_mode, st_uid=os.geteuid() + 1)

            monkeypatch.setattr(Path, "lstat", observe)
    state, detail = directory_results()["~/.local/bin"]
    assert state == "BLOCKED" and "private location" not in detail


def test_custom_xdg_targets_match_installer_and_protect_private_directories(preflight_home, monkeypatch):
    monkeypatch.setenv("XDG_DATA_HOME", str(preflight_home / "private-data"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(preflight_home / "private-config"))
    paths = local_install.install_paths()
    local_install._prepare_directories(paths)
    assert all(state == "PASS" and "absent" not in detail for state, detail in directory_results().values())
    for leaf in (paths.app, paths.config, paths.data, paths.releases,
                 paths.desktop_entry.parent, paths.icon.parent, paths.hud_launcher.parent):
        mode = leaf.stat().st_mode & 0o777
        leaf.chmod(0o755 if mode == 0o700 else 0o1777)
        results = directory_results()
        assert sum(state == "BLOCKED" for state, detail in results.values()) == 1
        assert "private-data" not in str(results) and "private-config" not in str(results)
        leaf.chmod(mode)


@pytest.mark.parametrize("name", ["HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME"])
@pytest.mark.parametrize("value", ["", "relative", "/bad/../path", "/bad\npath", "/" + "x" * 4096])
def test_invalid_directory_base_cannot_pass_or_leak(preflight_home, monkeypatch, name, value):
    monkeypatch.setenv(name, value)
    results = directory_results()
    assert results[name][0] == "BLOCKED"
    assert "relative" not in str(results) and "bad" not in str(results)


@pytest.mark.parametrize("option", [["--desktop"], ["--fixtures"], ["--test-ollama"], ["--expect-package", DIGEST]])
def test_preflight_cannot_hide_installed_checks(isolated, monkeypatch, option, capsys):
    monkeypatch.setattr(tester, "sys", SimpleNamespace(
        flags=SimpleNamespace(isolated=True), dont_write_bytecode=True, platform="linux"))
    monkeypatch.setattr(tester, "os", SimpleNamespace(geteuid=lambda: 1000))
    with pytest.raises(SystemExit) as error:
        tester.main(["--preflight", *option])
    assert error.value.code == 2 and "Run installed checks separately" in capsys.readouterr().err


def test_no_model_or_desktop_by_default(isolated):
    report = tester.run(expect_package=DIGEST)
    assert report["result"] == "CHECKS_PASSED"
    assert report["acceptance_authority"] is False
    assert states(report)["Build comparison"] == states(report)["Detector replay"] == "PASS"
    assert states(report)["Ollama response"] == states(report)["Desktop checks"] == "SKIP"
    assert "UNBOUND" in tester.text_report(report)


def test_build_mismatch_stops_before_application_checks(isolated, monkeypatch):
    monkeypatch.setattr(tester, "binding", unexpected)
    monkeypatch.setattr(tester, "replay", unexpected)
    report = tester.run(desktop=True, fixtures=True, test_ollama=True, expect_package="b" * 64)
    assert report["result"] == "REVIEW"
    assert states(report)["Build comparison"] == "FAIL"
    assert states(report)["Desktop checks"] == states(report)["Ollama response"] == "BLOCKED"


def test_reader_errors_do_not_export_paths_or_private_data(monkeypatch):
    def broken():
        raise OSError("/home/private/model-secret")

    monkeypatch.setattr(tester, "installed_package", broken)
    result = tester.run(test_ollama=True, desktop=True)
    assert states(result)["Installed wheel"] == "FAIL"
    assert "model-secret" not in json.dumps(result)
    assert "model-secret" not in tester.text_report(result)
    result["checks"][0]["detail"] = "<script>test</script>"
    html = tester.html_report(result)
    assert "<script>" not in html and "&lt;script&gt;" in html
    assert "default-src 'none'" in html


def test_empty_replay_cannot_pass(monkeypatch):
    monkeypatch.setattr(reference, "evaluate_corpus", lambda: dict(
        schema="synthetic-corpus-evaluation-v1", scenarios=[], evaluated_scenarios=0, all_match=True,
        action_status="not_attempted", persistence_status="not_attempted", network_access_performed=False))
    with pytest.raises(tester.CheckError):
        tester.replay()


@pytest.fixture
def desktop(isolated, monkeypatch):
    selected = config.AISettings(enabled=True)
    monkeypatch.setattr(tester, "desktop_identity", lambda *args: "desktop")
    monkeypatch.setattr(tester, "hud", lambda *args: "HUD")
    monkeypatch.setattr(tester, "history", lambda *args: "Historical only")
    monkeypatch.setattr(tester, "saved_ollama", lambda *args: selected)
    monkeypatch.setattr(tester, "replay", lambda: "Replay")
    monkeypatch.setattr(execution_boundary, "require_effects_allowed", lambda: None)
    return selected


def test_desktop_does_not_imply_a_model_request(desktop):
    assert states(tester.run(desktop=True))["Ollama response"] == "SKIP"


def test_only_explicit_probe_uses_existing_model_test(desktop, monkeypatch):
    calls = []

    def reply(settings, *, cancel_event):
        calls.append(settings)

    monkeypatch.setattr(ai_provider, "test_selected_model", reply)
    report = tester.run(desktop=True, test_ollama=True)
    assert calls == [desktop]
    assert states(report)["Ollama response"] == "PASS"
    assert "UNBOUND" in tester.text_report(report)
    assert desktop.model not in json.dumps(report)


@pytest.mark.parametrize("failure", ["INVALID_RESPONSE", "MODEL_MISMATCH", "PRIVATE_ERROR"])
def test_model_failure_never_reports_ready(desktop, monkeypatch, failure):
    def reject(*args, **kwargs):
        raise ai_provider.AIProviderError(failure)

    monkeypatch.setattr(ai_provider, "test_selected_model", reject)
    result = tester.run(desktop=True, test_ollama=True)
    assert states(result)["Ollama response"] == "FAIL"
    assert "PRIVATE_ERROR" not in json.dumps(result)
    assert "returned READY" not in json.dumps(result)


def test_stage_zero_refusal_does_not_start_probe(desktop, monkeypatch):
    def deny():
        raise execution_boundary.Stage0Denied()

    monkeypatch.setattr(execution_boundary, "require_effects_allowed", deny)
    monkeypatch.setattr(ModelTest, "prepare", unexpected)
    assert states(tester.run(desktop=True, test_ollama=True))["Ollama response"] == "FAIL"


def test_changed_selection_or_release_blocks_probe(desktop, monkeypatch):
    profiles = iter([desktop, config.AISettings(enabled=False)])
    monkeypatch.setattr(tester, "saved_ollama", lambda paths: next(profiles))
    assert states(tester.run(desktop=True, test_ollama=True))["Ollama response"] == "FAIL"


def test_saved_profile_is_private_fixed_and_closed(tmp_path, monkeypatch):
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.setattr(local_install, "_validate_directory_chain", lambda path: None)
    paths = SimpleNamespace(settings=None)
    profile = tmp_path / ".config/megalodon/qwen-profile.json"
    profile.parent.mkdir(parents=True)
    data = dict(schema="megalodon-local-model-v2", model="qwen3:8b", model_digest=DIGEST,
                compute_mode="auto", timeout_seconds=60)
    profile.write_text(json.dumps(data))
    profile.chmod(0o600)
    assert tester.saved_ollama(paths).model_digest == DIGEST
    profile.chmod(0o644)
    with pytest.raises(tester.CheckError):
        tester.saved_ollama(paths)
    profile.chmod(0o600)
    profile.write_text(json.dumps(dict(data, endpoint="not-allowed")))
    with pytest.raises(tester.CheckError):
        tester.saved_ollama(paths)
    profile.write_text('{"model":"a","model":"b"}')
    with pytest.raises(local_install.InstallError):
        tester.saved_ollama(paths)


@pytest.mark.parametrize("records", [[], [dict(source="scapy", status="completed", processed_count=12,
                                              started_at="2026-12-12T07:31:45Z", address="hidden")]])
def test_history_reports_only_aggregates(records, monkeypatch, tmp_path, tester_storage_ancestry):
    class Reader:
        def __init__(self, path):
            assert path == tmp_path / "megalodon.db"

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def summary(self):
            return dict(events=14, detections=2, text="hidden")

        def ingestion_runs(self, *, limit, source):
            assert (limit, source) == (1, "scapy")
            return records

    monkeypatch.setattr(storage, "DashboardStore", Reader)
    monkeypatch.setattr(config, "load_settings", lambda path: config.Settings(db_path=tmp_path / "megalodon.db"))
    detail = tester.history(SimpleNamespace(data=tmp_path, settings=None))
    assert "hidden" not in detail and "14 events" in detail
    assert ("Historical only" if records else "Live collection unverified") in detail


@pytest.mark.parametrize("case", ["valid", "changed", "missing", "extra", "unrecorded"])
def test_record_checks_actual_package_bytes(tmp_path, monkeypatch, case):
    from base64 import urlsafe_b64encode
    from hashlib import sha256

    metadata = tmp_path / "megalodon_defense-0.1.0.dist-info"
    metadata.mkdir()
    (metadata / "METADATA").write_text("Name: megalodon-defense\nVersion: 0.1.0\n")
    root = tmp_path / "megalodon"
    root.mkdir()
    init = root / "__init__.py"
    init.write_bytes(b"# demo\n")
    digest = sha256(init.read_bytes()).digest()
    encoded = urlsafe_b64encode(digest).decode().rstrip("=")
    (metadata / "RECORD").write_text(f"megalodon/__init__.py,sha256={encoded},7\n")
    dist = tester.metadata.Distribution.at(metadata)
    monkeypatch.setattr(tester.metadata, "distribution", lambda name: dist)
    monkeypatch.setattr(tester.util, "find_spec", lambda name: SimpleNamespace(origin=str(init)))
    monkeypatch.setattr(tester.sys, "prefix", str(tmp_path))
    if case == "valid":
        assert tester.installed_package() == ("0.1.0", sha256(b"__init__.py\0" + digest).hexdigest())
        return
    if case == "changed":
        init.write_bytes(b"# edit\n")
    elif case == "extra":
        (root / "new.py").write_text("unexpected")
    elif case == "missing":
        init.unlink()
    else:
        (metadata / "RECORD").write_text("megalodon/__init__.py,,7\n")
    with pytest.raises(tester.CheckError):
        tester.installed_package()


def test_fixture_only_profile_cannot_silently_skip_a_required_check(monkeypatch):
    from megalodon import drill

    def partial(*, fixtures_only):
        assert fixtures_only is True
        names = ("network", "canary", "persistence", "binaries", "ransomware", "listeners", "ancestry", "alerts")
        return dict(schema=drill.SCHEMA, profile="fixtures_only", passed=4, skipped=4, failed=0,
                    checks=[dict(name=name, status="skipped") for name in names])

    monkeypatch.setattr(drill, "run", partial)
    with pytest.raises(tester.CheckError):
        tester.fixture_drill()


def test_directory_refusal_blocks_dependent_checks_without_implying_damage(isolated, monkeypatch):
    def refuse(path):
        raise local_install.InstallError("untrusted owner: private-directory")

    monkeypatch.setattr(local_install, "_validate_directory_chain", refuse)
    monkeypatch.setattr(tester, "desktop_identity", lambda *args: tester.check_ancestry(Path.home()))
    monkeypatch.setattr(tester, "hud", unexpected)
    monkeypatch.setattr(tester, "history", unexpected)
    report = tester.run(desktop=True, test_ollama=True)
    assert states(report)["Managed installation"] == states(report)["Ollama response"] == "BLOCKED"
    assert "private-directory" not in json.dumps(report)
    assert report["result"] == "REVIEW"


@pytest.mark.parametrize("code,state,reason", [
    ("NO_DATABASE", "BLOCKED", "No audit database"),
    ("NO_DIRECTORY", "BLOCKED", "directory missing"),
    ("UNSAFE_DATABASE", "FAIL", "ownership"),
    ("UNSAFE_SIDECAR", "FAIL", "ownership"),
    ("INCOMPATIBLE_SCHEMA", "FAIL", "schema validation"),
    ("READ_BUSY", "FAIL", "busy"),
    ("OPEN_FAILED", "FAIL", "open or read failed"),
    ("secret", "FAIL", "open or read failed"),
])
def test_audit_diagnostic_is_bounded(desktop, tmp_path, monkeypatch, code, state, reason, tester_storage_ancestry):
    paths = SimpleNamespace(data=tmp_path, settings=None)
    monkeypatch.setattr(tester, "desktop_identity", lambda *a: paths)
    monkeypatch.setattr(tester, "history", ORIGINAL_HISTORY)
    monkeypatch.setattr(config, "load_settings", lambda path: config.Settings(db_path=tmp_path / "megalodon.db"))

    def reject(path):
        raise storage.StorageSchemaError("DASHBOARD_STORE:" + code)

    monkeypatch.setattr(storage, "DashboardStore", reject)
    report = tester.run(desktop=True)
    assert report["result"] == "REVIEW" and states(report)["Audit read"] == state
    for view in (tester.text_report(report), tester.html_report(report), json.dumps(report)):
        assert reason in view and "secret" not in view and str(tmp_path) not in view


def test_audit_mismatch_never_opens_custom_file(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "load_settings", lambda path: config.Settings(db_path=tmp_path / "other"))
    monkeypatch.setattr(storage, "DashboardStore", unexpected)
    with pytest.raises(tester.AuditIssue, match="differs"):
        tester.history(SimpleNamespace(data=tmp_path, settings=None))


@pytest.mark.parametrize("number,reason", [(11, "corruption"), (26, "format"), (5, "busy")])
def test_reader_sqlite_codes_are_classified_without_raw_messages(monkeypatch, tmp_path, number, reason, tester_storage_ancestry):
    import sqlite3

    def reject(path):
        cause = sqlite3.DatabaseError("private trace")
        cause.sqlite_errorcode = number
        raise storage.StorageSchemaError("DASHBOARD_STORE:OPEN_FAILED") from cause

    monkeypatch.setattr(config, "load_settings", lambda path: config.Settings(db_path=tmp_path / "megalodon.db"))
    monkeypatch.setattr(storage, "DashboardStore", reject)
    with pytest.raises(tester.AuditIssue, match=reason) as error:
        tester.history(SimpleNamespace(data=tmp_path, settings=None))
    assert "private trace" not in str(error.value)


@pytest.fixture
def catalog(desktop, tmp_path, monkeypatch, tester_storage_ancestry):
    from megalodon import managed_detections
    from megalodon.evidence_storage import EvidenceStorage

    if os.name != "posix":
        pytest.skip("POSIX managed evidence requires a private directory")
    monkeypatch.setattr(managed_detections, "HOME", str(tmp_path))
    root = managed_detections.folder()
    root.mkdir(mode=0o700, parents=True)
    paths = SimpleNamespace(data=tmp_path, settings=None)
    monkeypatch.setattr(tester, "desktop_identity", lambda *a: paths)
    monkeypatch.setattr(tester, "history", ORIGINAL_HISTORY)
    monkeypatch.setattr(config, "load_settings", lambda p: config.Settings(db_path=tmp_path / "megalodon.db"))
    monkeypatch.setattr(EvidenceStorage, "__init__", unexpected)
    return root


def segment(root, number, state="closed", records=1):
    from datetime import datetime, timezone
    from megalodon.models import PacketEvent

    name = f"{number:032x}"
    path = root / (name + ".db")
    stamp = datetime(2026, 1, number, tzinfo=timezone.utc)
    if state == "closed":
        with storage.Store(path) as db:
            for _ in range(records):
                db.record_event(PacketEvent(stamp, "192.0.2.1", "192.0.2.2", "TCP", 40000, 443))
    else:
        path.write_bytes(b"never open this as SQLite")
        path.chmod(0o600)
    info = path.stat()
    return dict(id=name, path=path.name, kind="core", category="packets", state=state,
                records=records, created_at=stamp.isoformat(), dev=info.st_dev, ino=info.st_ino)


def save_catalog(root, *entries):
    path = root / "catalog.json"
    path.write_text(json.dumps(dict(version=1, entries=entries)))
    path.chmod(0o600)
    return path


def test_managed_audit_without_default_reads_one_sealed_segment(catalog):
    earlier = segment(catalog, 1)
    newest = segment(catalog, 2, records=2)
    save_catalog(catalog, newest, earlier, segment(catalog, 3, "open", 0))
    before = {p.name: p.read_bytes() for p in catalog.iterdir()}
    report = tester.run(desktop=True)
    assert states(report)["Audit read"] == "PASS", report["checks"]
    assert "Events 2" in tester.text_report(report)
    assert "Catalog records 3" in tester.text_report(report)
    assert {p.name: p.read_bytes() for p in catalog.iterdir()} == before


def test_managed_selection_reports_protected_history_separately(catalog, tmp_path, monkeypatch):
    import sqlite3

    sealed = segment(catalog, 1)
    active = segment(catalog, 2, "open", 7)
    held = dict(segment(catalog, 3, "needs_review", 33), compaction_state="complete", compacted_to="f" * 32)
    save_catalog(catalog, active, held, sealed)
    with storage.Store(tmp_path / "megalodon.db"):
        pass
    original = sqlite3.connect
    opened = []

    def observe(uri, /, **kwargs):
        assert "?mode=ro&immutable=1&cache=private" in uri
        info = os.stat(uri.split("?")[0].removeprefix("file://"))
        opened.append((info.st_dev, info.st_ino))
        return original(uri, **kwargs)

    monkeypatch.setattr(sqlite3, "connect", observe)
    report = tester.run(desktop=True)
    assert opened == [(sealed["dev"], sealed["ino"])], tester.text_report(report)
    assert report["result"] == "REVIEW" and states(report)["Audit read"] == "PASS"
    assert states(report)["Managed history"] == "BLOCKED"
    for view in (tester.text_report(report), tester.html_report(report), json.dumps(report)):
        assert "selection is open" in view and "Catalog records 8" in view
        assert "Protected segments 1" in view and "Missing reciprocal rollup links 1" in view
        assert str(tmp_path) not in view and active["id"] not in view and held["id"] not in view


def test_managed_reciprocal_rollup_is_not_counted_as_packet_history(catalog):
    source = segment(catalog, 1)
    rollup = dict(segment(catalog, 2), category="packet_rollups", kind="generic", source_segment=source["id"])
    save_catalog(catalog, dict(source, compaction_state="complete", compacted_to=rollup["id"]), rollup)
    report = tester.run(desktop=True)
    assert states(report)["Managed history"] == "PASS" and "Catalog records 1" in tester.text_report(report)
    save_catalog(catalog, dict(source, compaction_state="complete", compacted_to=rollup["id"]),
                 dict(rollup, source_segment="f" * 32))
    assert states(tester.run(desktop=True))["Managed history"] == "BLOCKED"


def test_only_open_segment_does_not_fall_back_to_default(catalog, monkeypatch):
    save_catalog(catalog, segment(catalog, 1, "open"))
    monkeypatch.setattr(tester, "_default_history", unexpected)
    monkeypatch.setattr(tester, "_sealed_counts", unexpected)
    report = tester.run(desktop=True)
    assert states(report)["Audit read"] == "BLOCKED" and "after the HUD seals" in tester.text_report(report)


@pytest.mark.parametrize("case", [
    "identity", "missing", "link", "permissions", "wal", "journal", "count", "duplicate", "bad-path",
    "catalog-link", "catalog-mode", "duplicate-key", "version", "types", "open-replaced", "schema",
])
def test_invalid_managed_history_cannot_pass_by_fallback(catalog, monkeypatch, case):
    entry = segment(catalog, 2)
    path = catalog / entry["path"]
    if case == "identity":
        entry["ino"] += 1
    elif case == "missing":
        path.unlink()
    elif case == "link":
        target = path.rename(catalog / "private-name")
        path.symlink_to(target)
    elif case == "permissions":
        path.chmod(0o640)
    elif case in ("wal", "journal"):
        sidecar = Path(f"{path}-{case}")
        sidecar.write_bytes(b"private-name")
        sidecar.chmod(0o600)
    elif case == "count":
        entry["records"] += 1
    elif case == "bad-path":
        entry["path"] = "../private-name"
    elif case == "types":
        entry["records"] = True
    elif case == "open-replaced":
        entry.update(state="open", ino=entry["ino"] + 1)
    elif case == "schema":
        path.write_bytes(b"private-name")
    saved = save_catalog(catalog, entry, entry if case == "duplicate" else segment(catalog, 1))
    if case == "catalog-link":
        saved.symlink_to(saved.rename(catalog / "private-name"))
    elif case == "catalog-mode":
        saved.chmod(0o644)
    elif case == "duplicate-key":
        saved.write_text('{"version":1,"entries":[],"entries":[]}')
    elif case == "version":
        saved.write_text('{"version":2,"entries":[]}')
    monkeypatch.setattr(tester, "_default_history", unexpected)
    report = tester.run(desktop=True)
    assert report["result"] == "REVIEW" and states(report)["Audit read"] == "FAIL"
    assert "private-name" not in json.dumps(report) and str(catalog) not in json.dumps(report)
    if case == "count":
        assert "differs from the catalog" in tester.text_report(report)


def test_rotation_during_sample_requires_retry(catalog, monkeypatch):
    first = segment(catalog, 1)
    save_catalog(catalog, first)
    original = tester._sealed_counts

    def rotate(*args):
        result = original(*args)
        save_catalog(catalog, first, segment(catalog, 2))
        return result

    monkeypatch.setattr(tester, "_sealed_counts", rotate)
    report = tester.run(desktop=True)
    assert states(report)["Audit read"] == "BLOCKED" and "rotated" in tester.text_report(report)


@pytest.mark.parametrize("empty_catalog", [True, False])
def test_no_managed_entries_preserves_default_check(catalog, tmp_path, empty_catalog):
    if empty_catalog:
        save_catalog(catalog)
    with storage.Store(tmp_path / "megalodon.db"):
        pass
    report = tester.run(desktop=True)
    assert states(report)["Audit read"] == "PASS" and "0 events" in tester.text_report(report)
    assert "Managed history" not in states(report)


def test_legacy_core_only_accepts_registered_default(catalog, tmp_path):
    entry = segment(catalog, 1)
    default = (catalog / entry["path"]).rename(tmp_path / "megalodon.db")
    save_catalog(catalog, dict(entry, path=str(default), legacy=True))
    assert states(tester.run(desktop=True))["Audit read"] == "PASS"
    other = default.rename(tmp_path / "other.db")
    save_catalog(catalog, dict(entry, path=str(other), legacy=True))
    assert states(tester.run(desktop=True))["Audit read"] == "FAIL"


@pytest.mark.skipif(os.name != "posix", reason="POSIX managed evidence")
def test_managed_writer_can_seal_and_continue_after_audit(tmp_path, monkeypatch, tester_storage_ancestry):
    from datetime import datetime, timezone
    from megalodon import managed_detections
    from megalodon.evidence_storage import EvidenceStorage, GIB, ManagedDashboardReader
    from megalodon.models import PacketEvent

    monkeypatch.setattr(managed_detections, "HOME", str(tmp_path))
    paths = SimpleNamespace(data=tmp_path, settings=None)
    settings = config.Settings(db_path=tmp_path / "megalodon.db")
    monkeypatch.setattr(config, "load_settings", lambda p: settings)
    now = [datetime.now(timezone.utc).timestamp()]
    manager = EvidenceStorage(settings, home=tmp_path, clock=lambda: now[0], monotonic=lambda: now[0])
    try:
        manager.apply(manager.preview(dict(profile="home", retention_days=14, cap_bytes=GIB))["preview_id"])
        writer = manager.packet_writer()
        run = writer.start_ingestion_run("jsonl")
        for _ in range(2):
            now[0] += 3601
            event = PacketEvent(datetime.fromtimestamp(now[0], timezone.utc), "192.0.2.1", "192.0.2.2", "TCP", 40000, 443)
            writer.record_event_bundle(event, [], [], run_id=run)
        manager._save()
        with manager.lock:
            _, selected = ManagedDashboardReader(manager)._selected_path()
            plan = tester._selection(manager.root, settings.db_path)
            assert plan.selected[1] == selected["id"] != plan.sealed["id"]
        assert "Events 1" in tester.history(paths)
        writer.finish_ingestion_run(run, "source_exhausted")
        writer.close()
        assert tester._selection(manager.root, settings.db_path).sealed["id"] == selected["id"]
        assert "Events 1" in tester.history(paths)
    finally:
        manager.close()


@pytest.mark.skipif(os.name != "posix", reason="POSIX storage ancestry")
def test_tester_storage_keeps_unsafe_fixture_parent_rejected(tmp_path, tester_storage_ancestry):
    parent = tmp_path / "shared"
    parent.mkdir()
    leaf = parent / "private"
    leaf.mkdir(mode=0o700)
    parent.chmod(0o777)
    try:
        with pytest.raises(storage.StorageSchemaError, match=r"^EVIDENCE:UNSAFE_ANCESTOR$"):
            fd = storage._open_private_directory(leaf, create=False, prefix="EVIDENCE")
            os.close(fd)
    finally:
        parent.chmod(0o700)


@pytest.mark.parametrize("target,label", [
    ("replay", "Detector replay"),
    ("fixture_drill", "Temporary fixtures"),
    ("binding", "AI release policy"),
    ("hud", "Running HUD"),
    ("history", "Audit read"),
    ("saved_ollama", "Saved Ollama profile"),
])
def test_failed_prerequisite_prevents_model_contact(desktop, monkeypatch, target, label):
    def refuse(*args):
        raise ValueError("private diagnostic")

    monkeypatch.setattr(tester, target, refuse)
    monkeypatch.setattr(ModelTest, "prepare", unexpected)
    report = tester.run(desktop=True, fixtures=target == "fixture_drill", test_ollama=True)
    assert states(report)[label] == "FAIL"
    assert states(report)["Ollama response"] == "BLOCKED"
    assert label in report["checks"][-1]["detail"]
    assert "private diagnostic" not in json.dumps(report)
    assert report["result"] == "REVIEW"


def test_blocked_catalog_prevents_probe_even_when_audit_passes(desktop, monkeypatch):
    def held(paths, add):
        add("Managed history", "BLOCKED", "Protected segments")
        return "Counts verified"

    monkeypatch.setattr(tester, "history", held)
    monkeypatch.setattr(ModelTest, "prepare", unexpected)
    report = tester.run(desktop=True, test_ollama=True)
    assert states(report)["Audit read"] == "PASS"
    assert states(report)["Ollama response"] == "BLOCKED"
    assert "Managed history" in report["checks"][-1]["detail"]


@pytest.mark.parametrize("change_at,requests", [(2, 0), (3, 1)])
def test_changed_hud_cannot_report_ready(desktop, monkeypatch, change_at, requests):
    checks = []
    calls = []

    def verify(paths, digest):
        checks.append(digest)
        if len(checks) == change_at:
            raise ValueError("private identity")
        return "HUD"

    monkeypatch.setattr(tester, "hud", verify)
    monkeypatch.setattr(ai_provider, "test_selected_model",
                        lambda settings, *, cancel_event: calls.append(settings))
    report = tester.run(desktop=True, test_ollama=True)
    assert calls == [desktop] * requests
    assert states(report)["Ollama response"] == "FAIL"
    assert "returned READY" not in json.dumps(report)
    assert "private identity" not in json.dumps(report)


def test_missing_audit_and_empty_hud_result_both_block_probe(desktop, monkeypatch):
    def missing(*args):
        raise tester.AuditMissing("Audit unavailable.")

    monkeypatch.setattr(tester, "hud", lambda *args: None)
    monkeypatch.setattr(tester, "history", missing)
    monkeypatch.setattr(ModelTest, "prepare", unexpected)
    report = tester.run(desktop=True, test_ollama=True)
    assert states(report)["Running HUD"] == "FAIL"
    assert states(report)["Audit read"] == states(report)["Ollama response"] == "BLOCKED"
    assert "Running HUD, Audit read" in report["checks"][-1]["detail"]
