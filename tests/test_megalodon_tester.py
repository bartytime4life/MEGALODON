"""Isolated tester contracts. Never contact a running model or inspect owner data."""
import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from megalodon import ai_provider, config, execution_boundary, local_install, storage
from megalodon import reference
from megalodon.model_test import ModelTest


SPEC = importlib.util.spec_from_file_location(
    "megalodon_tester", Path(__file__).resolve().parents[1] / "tools/megalodon_tester.py")
tester = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(tester)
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
    for name in ("ensurepip", "venv", "sqlite3", "tomllib"):
        monkeypatch.setitem(tester.sys.modules, name, None if name == missing else SimpleNamespace())
    report = tester.run(preflight=True)
    assert report["acceptance_authority"] is False and "package_sha256" not in report
    assert report["scope"] == "python-prerequisites"
    assert all("Python prerequisites only" in view and "SHA-256" not in view
               for view in (tester.text_report(report), tester.html_report(report)))
    assert report["result"] == ("REVIEW" if missing else "CHECKS_PASSED")
    assert states(report)["ensurepip"] == ("BLOCKED" if missing == "ensurepip" else "PASS")
    if missing:
        assert states(report)[missing] == "BLOCKED"
    if missing == "ensurepip":
        assert "python3-venv" in tester.text_report(report)
        assert "python3-venv" in tester.html_report(report)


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
def test_history_reports_only_aggregates(records, monkeypatch, tmp_path):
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
