"""Offline presentation controls for report account-scope metadata."""
from __future__ import annotations

from copy import deepcopy

import pytest

from megalodon import security_report as sr


def report_for(account):
    return {
        "account": account,
        "account_scope": {
            "schema": "megalodon-account-scope-v1",
            "reported_account": account,
            "user_view": "included" if account == "user" else "not_in_report",
            "root_view": "included" if account == "root" else "not_in_report",
            "system_unit_markers": {"status": "observed", "count": 2},
            "system_protection": "unverified",
        },
        "host": "synthetic",
        "generated_at": "2026-12-06T19:00:00Z",
        "headline": "Synthetic saved report",
        "verdict": "gaps",
        "counts": dict.fromkeys(sr.RANK, 0),
        "coverage": {"ran": 0, "checks": 20, "errors": 0, "stale": 0},
        "next_steps": [],
        "more_steps": 0,
        "checks": [],
        "incidents": [],
        "incident_gap": None,
        "setup": [{"ok": None, "text": "Synthetic setup"}],
        "root_schedule": None,
    }


@pytest.mark.parametrize("account,expected", [
    ("user", "User-account report; root-account results are not included."),
    ("root", "Root-account report; separate user-account results are not included."),
])
def test_scope_visible_in_both_renderers_without_mutation(account, expected):
    report = report_for(account)
    prior = deepcopy(report)
    for rendered in (sr.text(report), sr.page(report)):
        assert "Account evidence" in rendered
        assert expected in rendered
        assert "System-wide protection: unverified." in rendered
        assert "System service-file markers observed: 2." in rendered
        assert "Configuration evidence only, not execution." in rendered
    assert report == prior


@pytest.mark.parametrize("count", [None, True, -1, 0, 201, "<script>synthetic</script>"])
def test_invalid_marker_count_is_unknown_and_not_copied(count):
    report = report_for("user")
    report["account_scope"]["system_unit_markers"]["count"] = count
    for rendered in (sr.text(report), sr.page(report)):
        assert "System service-file markers: unknown." in rendered
        assert "markers observed:" not in rendered
        assert "<script>" not in rendered


def test_legacy_or_contradictory_scope_is_not_promoted():
    for mode in ("missing", "inconsistent"):
        report = report_for("user")
        if mode == "missing":
            del report["account_scope"]
        else:
            report["account_scope"]["root_view"] = "included"
        for rendered in (sr.text(report), sr.page(report)):
            assert "Account scope metadata unavailable or inconsistent." in rendered
            assert "System-wide protection: unverified." in rendered
            assert "markers observed:" not in rendered


def test_elsewhere_preserves_visibility_of_retained_user_findings():
    report = report_for("user")
    report["root_schedule"] = {"jobs": ["report"], "command": "synthetic"}
    report["verdict"] = "elsewhere"
    report["counts"]["HIGH"] = 1
    report["checks"] = [{"status": "findings", "check": "persistence", "private": "PRIVATE_SYNTHETIC"}]
    prior = deepcopy(report)
    for rendered in (sr.text(report), sr.page(report)):
        assert "User-account finding categories retained in JSON: 1; may be historical." in rendered
        assert "This view does not display the saved user-account finding details." in rendered
        assert "PRIVATE_SYNTHETIC" not in rendered
    assert report == prior
