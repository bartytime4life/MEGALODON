"""The release provenance workflow writes to Sigstore's public log, so its trigger and permissions are fixed here:
only a pushed version tag starts it, only its one job can request an OIDC token, and every action is pinned."""
from __future__ import annotations

from pathlib import Path
import re

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github" / "workflows" / "release-provenance.yml"


def check(text: str) -> None:
    workflow = yaml.load(text, Loader=yaml.BaseLoader)
    assert workflow["on"] == {"push": {"tags": ["v[0-9]+.[0-9]+.[0-9]+"]}}, "only a pushed version tag may start it"
    assert workflow["permissions"] == {"contents": "read"}
    jobs = workflow["jobs"]
    assert list(jobs) == ["attest"]
    assert jobs["attest"]["permissions"] == {"contents": "read", "id-token": "write", "attestations": "write"}
    uses = [step["uses"] for step in jobs["attest"]["steps"] if "uses" in step]
    assert uses and all(re.fullmatch(r"[\w.-]+/[\w.-]+@[0-9a-f]{40}", u) for u in uses), uses
    assert any(u.startswith("actions/attest-build-provenance@") for u in uses)
    run = "\n".join(step.get("run", "") for step in jobs["attest"]["steps"])
    assert 'test "$TAG" = "v$version"' in run
    assert "--require-hashes --only-binary=:all:" in run and "PIP_NO_INDEX=1" in run
    assert "persist-credentials" in str(jobs["attest"]["steps"][0])
    assert "gh-action-pypi-publish" not in text and "action-gh-release" not in text, "attest, never publish"


def test_the_release_provenance_workflow_runs_only_on_version_tags_with_scoped_permissions():
    check(WORKFLOW.read_text(encoding="utf-8"))


@pytest.mark.parametrize("damage", [
    ("    tags:\n", "    branches: [main]\n    tags:\n"),
    ("on:\n  push:\n", "on:\n  pull_request:\n  push:\n"),
    ("permissions:\n  contents: read\n\nconcurrency", "permissions:\n  contents: read\n  id-token: write\n\nconcurrency"),
    ("@4d101475d8b20a2381f78447822ac1eab6504dd8 # v4.2.2", "@v4"),
    ('test "$TAG" = "v$version"\n', "\n"),
])
def test_a_widened_trigger_permission_or_floating_action_is_refused(damage):
    text = WORKFLOW.read_text(encoding="utf-8")
    assert damage[0] in text
    with pytest.raises((AssertionError, KeyError)):
        check(text.replace(damage[0], damage[1], 1))
