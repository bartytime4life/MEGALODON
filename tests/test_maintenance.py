"""Offline observation boundary and dashboard integration checks."""

import json
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker
import pytest

from megalodon.dashboard_assets import INDEX_HTML
from megalodon.dashboard_maintenance import MAINTENANCE_JS

SCHEMA = json.loads((Path(__file__).parents[1] / "contracts/maintenance/v1/schema.json").read_text("utf-8"))
CHECK = Draft202012Validator(SCHEMA, format_checker=FormatChecker())
ROW = dict(device="Lab", platform="ubuntu", release="noble", product="demo",
           before="2.0+backport", version="2.1", after="2.1", id="USN-123-1",
           day="2026-12-01", retrieved=None, source="operator", time="2026-12-20T01:00:00Z",
           restart="Unknown", report="USER_REPORTED_INSTALLED", state="USER_REPORTED_INSTALLED",
           verified=False, recovery="backup-or-supplier")


def test_observation_only():
    CHECK.check_schema(SCHEMA)
    CHECK.validate(ROW)
    for invalid in (dict(verified=True), dict(state="VERIFIED"), dict(report="UPDATE_AVAILABLE"),
                    dict(state="UNSUPPORTED"), dict(source="ai"), dict(device="a\n"),
                    dict(device="A" * 33), dict(time="yesterday"), dict(restart="Pending"),
                    dict(after="9" * 121), dict(url="https://example.invalid")):
        assert not CHECK.is_valid({**ROW, **invalid})


@pytest.mark.parametrize("platform", ["windows", "macos", "ubuntu"])
def test_version_and_support_remain_unconfirmed(platform):
    # Same text, superseding build, distribution backport or no subsequent observation.
    for version in ("2.1", "build-2026.12", "2.0+backport", ""):
        CHECK.validate(dict(ROW, platform=platform, after=version))
    CHECK.validate(dict(ROW, platform=platform, restart="Pending", state="RESTART_PENDING"))
    CHECK.validate(dict(ROW, platform=platform, restart="Pending", report="FAILED", state="FAILED"))


def test_equipment_has_no_firmware_target_even_with_revision():
    equipment = dict(kind="router", manufacturer="Example", revision="B", supportReport="unknown",
                     documentationRef="Guide", lastChecked=None, backup="unknown",
                     window="Weekend", recoveryRef="Manual")
    row = dict(ROW, platform="equipment", product="Example model", equipment=equipment)
    assert not CHECK.is_valid(row)
    row["version"] = ""
    CHECK.validate(row)
    del equipment["revision"]
    assert not CHECK.is_valid(row)


def test_guidance_is_local_and_uses_existing_picker():
    panel = INDEX_HTML.split('id="workspace-intel"', 1)[1].split("</section>", 1)[0]
    assert panel.count('id="maint"') == 1
    assert panel.count('id="ki-usn-file"') == 1
    for token in ("fetch(", "request(", "localStorage", "sessionStorage", "innerHTML",
                  "setInterval", "setTimeout", "sendBeacon", "WebSocket"):
        assert token not in MAINTENANCE_JS
