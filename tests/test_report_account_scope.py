"""Synthetic account-scope controls; never inspect the executing host's results or units."""
from __future__ import annotations

from copy import deepcopy
from datetime import datetime, timezone
import json

import pytest

from megalodon import schedule, security_report as sr

NOW = datetime(2026, 12, 6, 19, 0, tzinfo=timezone.utc)


@pytest.fixture
def scoped_report(tmp_path, monkeypatch):
    system_units = tmp_path / "system"
    user_units = tmp_path / "user"
    system_units.mkdir()
    user_units.mkdir()
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setattr(schedule, "unit_dir", lambda system: system_units if system else user_units)
    monkeypatch.setattr(sr, "_live_states", lambda system, runner: {})
    monkeypatch.setattr(sr, "_setup", lambda system: [])
    monkeypatch.setattr(sr, "_incidents", lambda hours, now, clock=None: ([], None))
    monkeypatch.setattr(sr, "_typed_program", lambda system: "megalodon")

    # Only the synthetic current-account store may be consulted.
    calls = []
    records = {
        "persistence": dict(
            ran=True, exit_code=1, at="2026-12-04T12:00:00Z", findings=1,
            result=dict(findings=[dict(rule_id="PERSISTENCE_ADDED", severity="HIGH")],
                        gaps=["a resource was skipped"]),
        ),
        "binaries": dict(
            ran=True, exit_code=0, at="2026-12-06T18:50:00Z", findings=0,
            result=dict(findings=[], gaps=["a resource was skipped"]),
        ),
    }

    def latest(*, folder=None):
        calls.append(folder)
        assert folder is None, "no alternate-account store may be opened"
        return deepcopy(records)

    monkeypatch.setattr(sr.results, "latest", latest)

    def make(system, system_jobs=(), user_jobs=()):
        for folder, jobs in ((system_units, system_jobs), (user_units, user_jobs)):
            for name in jobs:
                (folder / f"megalodon-{name}.service").write_text(
                    f"{schedule.MARKER}\n[Service]\nExecStart=/usr/bin/megalodon {name} check\n",
                    encoding="utf-8",
                )
        return sr.build(now=NOW, system=system)

    return make, calls, system_units, user_units


@pytest.mark.parametrize(
    "system,system_jobs,user_jobs,expected_account,expected_count,elsewhere",
    [
        (False, (), (), "user", None, False),
        (False, (), ("egress",), "user", None, False),
        (False, ("report",), (), "user", 1, True),
        (False, ("persistence", "report"), ("egress",), "user", 2, False),
        (True, ("report",), (), "root", 1, False),
        (True, (), (), "root", None, False),
    ],
)
def test_account_scope_matrix(scoped_report, system, system_jobs, user_jobs,
                              expected_account, expected_count, elsewhere):
    make, calls, _, _ = scoped_report
    report = make(system, system_jobs, user_jobs)
    scope = report["account_scope"]
    assert report["schema"] == "megalodon-security-report-v1"
    assert report["account"] == scope["reported_account"] == expected_account
    assert scope["schema"] == "megalodon-account-scope-v1"
    for account in ("user", "root"):
        assert scope[f"{account}_view"] == ("included" if account == expected_account else "not_in_report")
    assert scope["system_unit_markers"] == {
        "status": "observed" if expected_count is not None else "unknown",
        "count": expected_count,
    }
    assert scope["system_protection"] == "unverified"
    assert bool(report["root_schedule"]) is elsewhere
    assert report["verdict"] == ("elsewhere" if elsewhere else "act")
    assert calls == [None], "report must not read a second result store"
    checks = {row["check"]: row for row in report["checks"]}
    assert set(checks) == {name for name, info in sr.CHECKS.items() if not info.get("opt_in")}
    assert checks["persistence"]["status"] == "findings"
    assert checks["persistence"]["stale"] is True
    assert checks["persistence"]["gaps"] == ["a resource was skipped"]
    assert report["counts"]["HIGH"] == 1
    assert checks["binaries"]["status"] == "clean"
    assert checks["binaries"]["gaps"] == ["a resource was skipped"]
    assert "problem" not in checks["binaries"], "scope gap is not an execution failure"
    assert checks["credentials"]["status"] == "never_run"
    assert report["coverage"]["ran"] == 2
    assert report["coverage"]["never_run"] == len(checks) - 2
    assert report["coverage"]["stale"] == 1


def test_unmarked_system_unit_is_not_counted(scoped_report):
    make, _, system_units, _ = scoped_report
    (system_units / "megalodon-report.service").write_text("[Service]\n", encoding="utf-8")
    scope = make(False)["account_scope"]
    assert scope["system_unit_markers"] == {"status": "unknown", "count": None}


def test_account_metadata_does_not_copy_unit_contents(scoped_report):
    make, _, system_units, _ = scoped_report
    (system_units / "megalodon-report.service").write_text(
        f"{schedule.MARKER}\n[Service]\nEnvironment=PRIVATE_SYNTHETIC_VALUE\n",
        encoding="utf-8",
    )
    scope = make(False)["account_scope"]
    assert scope["system_unit_markers"]["count"] == 1
    assert "PRIVATE_SYNTHETIC_VALUE" not in json.dumps(scope)
    assert "command" not in scope["system_unit_markers"]


def test_existing_root_schedule_marker_count_is_reused(monkeypatch):
    def unexpected(system):
        pytest.fail("existing marked-unit evidence should not be reread")

    monkeypatch.setattr(sr, "_marked_units", unexpected)
    scope = sr._account_scope(False, {"jobs": ["report"], "command": "not copied"})
    assert scope["system_unit_markers"] == {"status": "observed", "count": 1}
    assert scope["root_view"] == "not_in_report"
    assert scope["system_protection"] == "unverified"
    assert "not copied" not in json.dumps(scope)
